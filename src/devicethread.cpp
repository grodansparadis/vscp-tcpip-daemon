// devicethread.cpp
//
// This file is part of the VSCP (https://www.vscp.org)
//
// Copyright (C) 2000-2027 Ake Hedman and contributors, the VSCP Project
// <info@vscp.org>
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 2 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: GPL-2.0-only
//

// The driver threads. deviceThread() loads a driver library and starts its
// worker threads: for a level I (CANAL) driver one that receives from the
// driver and one that writes to it, for a level II driver the same for VSCP
// events. Events from a driver go to the main receive queue; events for a
// driver come from its client's send queue.
//

#define _POSIX

#include <dlfcn.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifndef WIN32
#include <sys/wait.h>
#endif
#include <unistd.h>

#include "spdlog/spdlog.h"

#include "controlobject.h"

// #include <dllist.h>
#include <canal-macro.h>
#include <level2drvdef.h>
#include <vscp.h>
#include <vscphelper.h>

#include "devicethread.h"

///////////////////////////////////////////////////////////////////////////////
// abortDeviceThread
//
// Leaves the device thread early, after its client item has been added to
// the client list: closes the driver if it was opened, unloads its library,
// and removes the client item. Before, these exits left the client listed
// as an interface (receiving events no one read) and the device with a
// pointer to it, and an open driver was never closed before its library was
// unloaded.
//
// @param pObj Control object
// @param pDevItem The device
// @param hdll Handle of the driver library, or nullptr if it was not loaded
// @param bOpened True if the driver was opened (CanalOpen/VSCPOpen succeeded)
// @return NULL, the thread's result
//

static void*
abortDeviceThread(CControlObject* pObj,
                  CDeviceItem* pDevItem,
                  void* hdll,
                  bool bOpened)
{
    if (bOpened) {
        if ((VSCP_DRIVER_LEVEL1 == pDevItem->getLevel()) &&
            (NULL != pDevItem->getProcCanalClose())) {
            pDevItem->getProcCanalClose()(pDevItem->getOpenHandle());
        }
        else if ((VSCP_DRIVER_LEVEL2 == pDevItem->getLevel()) &&
                 (NULL != pDevItem->getProcVSCPClose())) {
            pDevItem->getProcVSCPClose()(pDevItem->getOpenHandle());
        }
    }

    if (NULL != hdll) {
        dlclose(hdll);
    }

    CClientItem* pClientItem = pDevItem->getClientItem();
    pDevItem->setClientItem(NULL);
    if (NULL != pClientItem) {
        pObj->getClientList().removeClient(pClientItem);
    }

    return NULL;
}

///////////////////////////////////////////////////////////////////////////////
// deviceThread
//
// The thread of one driver (pData is its CDeviceItem). It loads the driver
// library, resolves its functions, opens it, registers the driver as a
// client and starts the receive and write threads for its level, then waits
// until the driver is asked to stop, stops those threads, closes the driver
// and unloads the library.
//

void*
deviceThread(void* pdata)
{
    CDeviceItem* pDevItem = (CDeviceItem*)pdata;
    if (NULL == pDevItem) {
        spdlog::error("No device item defined. Aborting device thread!");
        return NULL;
    }

    // Must have a valid pointer to the control object
    CControlObject* pObj = pDevItem->getControlObject();
    if (NULL == pObj) {
        spdlog::error("No control object defined. Aborting device thread!");
        return NULL;
    }

    // We need to create a clientitem and add this object to the list
    CClientItem* pClientItem = new CClientItem;
    if (NULL == pClientItem) {
        return NULL;
    }
    pDevItem->setClientItem(pClientItem);

    // This is now an active Client
    pClientItem->setOpen(true);
    if (VSCP_DRIVER_LEVEL1 == pDevItem->getLevel()) {
        pClientItem->setInterfaceType(
          CClientItem::CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL1);
    }
    else if (VSCP_DRIVER_LEVEL2 == pDevItem->getLevel()) {
        pClientItem->setInterfaceType(
          CClientItem::CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL2);
    }

    pClientItem->setDateTimeStartedNow();
    pClientItem->setDeviceName("driver_" + pDevItem->getName());

    spdlog::debug("Devicethread: Starting {}",
                  pClientItem->getDeviceName().c_str());

    // Add the client to the Client List
    cguid guid = pDevItem->getInterfaceGUID();
    if (!pObj->addClient(pClientItem, guid)) {
        // Failed to add client
        delete pDevItem->getClientItem();
        pDevItem->setClientItem(NULL);
        spdlog::error(
          "Devicethread: Failed to add client. Terminating thread.");
        return NULL;
    }

    // The client has the driver's GUID ("guid" in the configuration). If
    // that is empty, use the server GUID with the client id in bytes 12-13,
    // so events from the driver do not get a zero GUID.
    if (pDevItem->getInterfaceGUID().isNULL()) {
        cguid ifguid = pObj->getGUID();
        ifguid.setClientID(pClientItem->getClientID());
        ifguid.setNicknameID(0);
        pClientItem->setInterfaceGUID(ifguid);
    }

    void* hdll; // dl/dll handle

    // Load dynamic library
    hdll = dlopen(pDevItem->getPath().c_str(), RTLD_LAZY);
    if (!hdll) {
        spdlog::error("Devicethread: Unable to load dynamic library. path = {}",
                      pDevItem->getPath().c_str());
        return abortDeviceThread(pObj, pDevItem, nullptr, false);
    }

    //*************************************************************************
    //                         Level I drivers
    //*************************************************************************
    if (VSCP_DRIVER_LEVEL1 == pDevItem->getLevel()) {

        // Now find methods in library

        spdlog::debug("Loading level I driver: {}",
                      pDevItem->getName().c_str());

        // * * * * CANAL OPEN * * * *
        pDevItem->setProcCanalOpen((LPFNDLL_CANALOPEN)dlsym(hdll, "CanalOpen"));
        const char* dlsym_error = dlerror();

        if (dlsym_error) {
            // Free the library
            spdlog::error("{} : Unable to get dl entry for CanalOpen.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL CLOSE * * * *
        pDevItem->setProcCanalClose(
          (LPFNDLL_CANALCLOSE)dlsym(hdll, "CanalClose"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalClose.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GETLEVEL * * * *
        pDevItem->setProcCanalGetLevel(
          (LPFNDLL_CANALGETLEVEL)dlsym(hdll, "CanalGetLevel"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalGetLevel.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL SEND * * * *
        pDevItem->setProcCanalSend((LPFNDLL_CANALSEND)dlsym(hdll, "CanalSend"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalSend.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL DATA AVAILABLE * * * *
        pDevItem->setProcCanalDataAvailable(
          (LPFNDLL_CANALDATAAVAILABLE)dlsym(hdll, "CanalDataAvailable"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalDataAvailable.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL RECEIVE * * * *
        pDevItem->setProcCanalReceive(
          (LPFNDLL_CANALRECEIVE)dlsym(hdll, "CanalReceive"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalReceive.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GET STATUS * * * *
        pDevItem->setProcCanalGetStatus(
          (LPFNDLL_CANALGETSTATUS)dlsym(hdll, "CanalGetStatus"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalGetStatus.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GET STATISTICS * * * *
        pDevItem->setProcCanalGetStatistics(
          (LPFNDLL_CANALGETSTATISTICS)dlsym(hdll, "CanalGetStatistics"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalGetStatistics.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL SET FILTER * * * *
        pDevItem->setProcCanalSetFilter(
          (LPFNDLL_CANALSETFILTER)dlsym(hdll, "CanalSetFilter"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalSetFilter.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL SET MASK * * * *
        pDevItem->setProcCanalSetMask(
          (LPFNDLL_CANALSETMASK)dlsym(hdll, "CanalSetMask"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalSetMask.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GET VERSION * * * *
        pDevItem->setProcCanalGetVersion(
          (LPFNDLL_CANALGETVERSION)dlsym(hdll, "CanalGetVersion"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalGetVersion.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GET DLL VERSION * * * *
        pDevItem->setProcCanalGetDllVersion(
          (LPFNDLL_CANALGETDLLVERSION)dlsym(hdll, "CanalGetDllVersion"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for CanalGetDllVersion.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * CANAL GET VENDOR STRING * * * *
        pDevItem->setProcCanalGetVendorString(
          (LPFNDLL_CANALGETVENDORSTRING)dlsym(hdll, "CanalGetVendorString"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            // Free the library
            spdlog::error(
              "{}: Unable to get dl entry for CanalGetVendorString.",
              pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // ******************************
        //     Generation 2 Methods
        // ******************************

        // * * * * CANAL BLOCKING SEND * * * *
        pDevItem->setProcCanalBlockingSend(
          (LPFNDLL_CANALBLOCKINGSEND)dlsym(hdll, "CanalBlockingSend"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            spdlog::debug(
              "{}: The driver has no CanalBlockingSend (optional, "
              "generation 1 driver).",
              pDevItem->getName().c_str());
            pDevItem->setProcCanalBlockingSend(nullptr);
        }

        // * * * * CANAL BLOCKING RECEIVE * * * *
        pDevItem->setProcCanalBlockingReceive(
          (LPFNDLL_CANALBLOCKINGRECEIVE)dlsym(hdll, "CanalBlockingReceive"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            spdlog::debug(
              "{}: The driver has no CanalBlockingReceive (optional, "
              "generation 1 driver); CanalReceive and CanalSend are polled.",
              pDevItem->getName().c_str());
            pDevItem->setProcCanalBlockingReceive(nullptr);
        }

        // * * * * CANAL GET DRIVER INFO * * * *
        pDevItem->setProcCanalGetDriverInfo(
          (LPFNDLL_CANALGETDRIVERINFO)dlsym(hdll, "CanalGetDriverInfo"));
        dlsym_error = dlerror();
        if (dlsym_error) {
            spdlog::debug("{}: The driver has no CanalGetDriverInfo "
                          "(optional, generation 1 driver).",
                          pDevItem->getName().c_str());
            pDevItem->setProcCanalGetDriverInfo(nullptr);
        }

        // Open the device
        pDevItem->setOpenHandle(pDevItem->getProcCanalOpen()(
          pDevItem->getConfigurationString().c_str(),
          pDevItem->getDeviceFlags()));

        // Check if the driver opened properly
        if (pDevItem->getOpenHandle() <= 0) {
            spdlog::error("{}: CanalOpen of the level I driver failed (handle {}), "
                          "the driver is not used. Driver: {} Configuration: '{}' "
                          "Flags: {}. Check the configuration string and flags (see "
                          "the driver's documentation), that the device exists and that "
                          "the daemon's user may open it (e.g. member of dialout for a "
                          "serial port).",
                          pDevItem->getName(),
                          pDevItem->getOpenHandle(),
                          pDevItem->getPath(),
                          pDevItem->getConfigurationString(),
                          pDevItem->getDeviceFlags());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        spdlog::debug("{}: [Device tread] Level I Driver open.",
                      pDevItem->getName().c_str());

        // Get Driver Level
        pDevItem->setLevel(
          pDevItem->getProcCanalGetLevel()(pDevItem->getOpenHandle()));

        //  * * * Level I Driver * * *

        // Check if blocking driver is available
        if (NULL != pDevItem->getProcCanalBlockingReceive()) {

            // * * * * Blocking version * * * *

            spdlog::debug("{}: [Device tread] Level I blocking version.",
                          pDevItem->getName().c_str());

            /////////////////////////////////////////////////////////////////////////////
            //                      Device write worker thread
            /////////////////////////////////////////////////////////////////////////////

            pthread_t threadLevel1Write;
            if (pthread_create(&threadLevel1Write,
                               NULL,
                               deviceLevel1WriteThread,
                               pDevItem)) {
                spdlog::error(
                  "{}: Unable to run the device write worker thread.",
                  pDevItem->getName().c_str());
                return abortDeviceThread(pObj, pDevItem, hdll, true);
            }
            pDevItem->setThreadLevel1Write(threadLevel1Write);

            /////////////////////////////////////////////////////////////////////////////
            // Device read worker thread
            /////////////////////////////////////////////////////////////////////////////
            pthread_t threadLevel1Receive;
            if (pthread_create(&threadLevel1Receive,
                               NULL,
                               deviceLevel1ReceiveThread,
                               pDevItem)) {
                spdlog::error(
                  "{}: Unable to run the device read worker thread.",
                  pDevItem->getName().c_str());
                pDevItem->setQuit(true);
                pthread_join(pDevItem->getThreadLevel1Write(), NULL);
                return abortDeviceThread(pObj, pDevItem, hdll, true);
            }
            pDevItem->setThreadLevel1Receive(threadLevel1Receive);

            // Just sit and wait until the end of the world as we know it...
            while (!pDevItem->isQuit()) {
                sleep(1);
            }

            // Signal worker threads to quit
            pDevItem->setQuit(true);

            spdlog::debug("{}: [Device tread] Level I work loop ended.",
                          pDevItem->getName().c_str());

            // Wait for workerthreads to abort
            pthread_join(pDevItem->getThreadLevel1Write(), NULL);
            pthread_join(pDevItem->getThreadLevel1Receive(), NULL);
        }
        else {

            // * * * * Non blocking version * * * *

            spdlog::debug("{}: [Device tread] Level I NON Blocking version.",
                          pDevItem->getName().c_str());

            bool bActivity;
            while (!pDevItem->isQuit()) {

                bActivity = false;
                /////////////////////////////////////////////////////////////////////////////
                //                           Receive from device
                /////////////////////////////////////////////////////////////////////////////
                canalMsg msg;
                if (pDevItem->getProcCanalDataAvailable()(
                      pDevItem->getOpenHandle())) {

                    if (CANAL_ERROR_SUCCESS == pDevItem->getProcCanalReceive()(
                                                 pDevItem->getOpenHandle(),
                                                 &msg)) {

                        bActivity = true;

                        // There must be room in the receive queue
                        if (true/*pObj->getMaxItemsInClientReceiveQueue() >
                            pObj->getClientList().getOutputQueueSize()*/) {

                            vscpEvent* pev = new vscpEvent;
                            if (NULL != pev) {

                                // Set driver GUID if set
                                if (pDevItem->getInterfaceGUID().isNULL()) {
                                    pDevItem->getInterfaceGUID().writeGUID(
                                      pev->GUID);
                                }
                                else {
                                    // If no driver GUID set use interface GUID
                                    pClientItem->getInterfaceGUID().writeGUID(
                                      pev->GUID);
                                }

                                // Convert CANAL message to VSCP event
                                vscp_convertCanalToEvent(
                                  pev,
                                  &msg,
                                  (unsigned char*)pClientItem
                                    ->getInterfaceGUID()
                                    .getGUID());

                                pev->obid = pClientItem->getClientID();

                                if (!pObj->getClientList().enqueueReceiveEvent(
                                      pev)) {
                                    vscp_deleteEvent_v2(&pev);
                                }
                            }
                        }
                    }
                } // data available

                // * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
                //          Send messages (if any) in the output queue
                // * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *

                vscpEvent* pev =
                  pClientItem->getEventFromSendQueue(false);
                if (NULL != pev) {
                    bActivity = true;

                    // Trow away Level II event on Level I interface
                    if ((CClientItem::
                           CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL1 ==
                         pClientItem->getInterfaceType()) &&
                        (pev->vscp_class > 512)) {
                        // Remove the event and the node
                        vscpEvent* pRemovedEvent =
                          pClientItem->getEventFromSendQueue(true);
                        spdlog::trace(
                          "Level II event on Level I queue thrown away. "
                          "class={}, type={}",
                          pev->vscp_class,
                          pev->vscp_type);
                        // _v2 frees the event, not only its data
                        vscp_deleteEvent_v2(&pRemovedEvent);
                        continue;
                    }

                    canalMsg canmsg;
                    vscp_convertEventToCanal(&canmsg, pev);
                    if (CANAL_ERROR_SUCCESS ==
                        pDevItem->getProcCanalSend()(pDevItem->getOpenHandle(),
                                                     &canmsg)) {
                        // Remove the event and the node. _v2 frees the
                        // event, not only its data.
                        vscpEvent* pRemovedEvent =
                          pClientItem->getEventFromSendQueue(true);
                        vscp_deleteEvent_v2(&pRemovedEvent);
                    }
                    else {
                        // Another try
                        // pObj->m_semClientOutputQueue.Post();
                    }

                } // events

                if (!bActivity) {
                    usleep(100000); // 100 ms
                }

                bActivity = false;

            } // while working - non blocking

        } // if blocking/non blocking

        spdlog::debug("{}: [Device tread] Level I Work loop ended.",
                      pDevItem->getName().c_str());

        // Close CANAL channel
        pDevItem->getProcCanalClose()(pDevItem->getOpenHandle());

        spdlog::debug("{}: [Device tread] Level I Closed.",
                      pDevItem->getName().c_str());

        // The worker threads are not joined here: the blocking version has
        // joined them already, and the non-blocking version has none. Joining
        // them again (or joining never-created thread handles) is undefined
        // behaviour and could crash or hang the daemon when a level I driver
        // was stopped.
        pDevItem->setQuit(true);

        dlclose(hdll);
    }

    //*************************************************************************
    //                         Level II drivers
    //*************************************************************************

    else if (VSCP_DRIVER_LEVEL2 == pDevItem->getLevel()) {

        // Now find methods in library
        spdlog::info("Loading level II driver: <{}>",
                     pDevItem->getName().c_str());

        // * * * * VSCP OPEN * * * *
        pDevItem->setProcVSCPOpen((LPFNDLL_VSCPOPEN)dlsym(hdll, "VSCPOpen"));
        if (NULL == pDevItem->getProcVSCPOpen()) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for VSCPOpen.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * VSCP CLOSE * * * *
        pDevItem->setProcVSCPClose((LPFNDLL_VSCPCLOSE)dlsym(hdll, "VSCPClose"));
        if (NULL == pDevItem->getProcVSCPClose()) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for VSCPClose.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * VSCPWRITE * * * *
        pDevItem->setProcVSCPWrite((LPFNDLL_VSCPWRITE)dlsym(hdll, "VSCPWrite"));
        if (NULL == pDevItem->getProcVSCPWrite()) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for VSCPWrite.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * VSCPREAD * * * *
        pDevItem->setProcVSCPRead((LPFNDLL_VSCPREAD)dlsym(hdll, "VSCPRead"));
        if (NULL == pDevItem->getProcVSCPRead()) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for VSCPBlockingReceive.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        // * * * * VSCP GET VERSION * * * *
        pDevItem->setProcVSCPGetVersion(
          (LPFNDLL_VSCPGETVERSION)dlsym(hdll, "VSCPGetVersion"));
        if (NULL == pDevItem->getProcVSCPGetVersion()) {
            // Free the library
            spdlog::error("{}: Unable to get dl entry for VSCPGetVersion.",
                          pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        spdlog::debug("{}: Discovered all methods\n",
                      pDevItem->getName().c_str());

        // Open up the driver with the GUID from its configuration ("guid"),
        // as vscp-mqtt-daemon does
        cguid drvGuid = pDevItem->getInterfaceGUID();
        pDevItem->setOpenHandle(pDevItem->getProcVSCPOpen()(
          pDevItem->getConfigurationString().c_str(),
          drvGuid.getGUID()));

        if (0 == pDevItem->getOpenHandle()) {
            // Free the library
            spdlog::error(
              "{}: VSCPOpen of the level II driver failed, the driver is not used. "
              "Driver: {} Configuration file: {}. Check that the configuration "
              "file exists, is valid and can be read by the daemon's user; the "
              "driver's own log may say more.",
              pDevItem->getName(),
              pDevItem->getPath(),
              pDevItem->getConfigurationString());
            return abortDeviceThread(pObj, pDevItem, hdll, false);
        }

        spdlog::debug("{}: [Device tread] Level II Open.",
                      pDevItem->getName().c_str());

        /////////////////////////////////////////////////////////////////////////////
        // Level II - Device write worker thread
        /////////////////////////////////////////////////////////////////////////////

        pthread_t threadLevel2Write;
        if (pthread_create(&threadLevel2Write,
                           NULL,
                           deviceLevel2WriteThread,
                           pDevItem)) {
            spdlog::error(
              "{}: Unable to run the device Level II write worker thread.",
              pDevItem->getName().c_str());
            return abortDeviceThread(pObj, pDevItem, hdll, true);
        }
        pDevItem->setThreadLevel2Write(threadLevel2Write);

        spdlog::debug("{}: [Device tread] Level II Write thread created.",
                      pDevItem->getName().c_str());

        /////////////////////////////////////////////////////////////////////////////
        // Level II - Device read worker thread
        /////////////////////////////////////////////////////////////////////////////

        pthread_t threadLevel2Receive;
        if (pthread_create(&threadLevel2Receive,
                           NULL,
                           deviceLevel2ReceiveThread,
                           pDevItem)) {
            spdlog::error(
              "{}: Unable to run the device Level II read worker thread.",
              pDevItem->getName().c_str());
            pDevItem->setQuit(true);
            pthread_join(pDevItem->getThreadLevel2Write(), NULL);
            return abortDeviceThread(pObj, pDevItem, hdll, true);
        }
        pDevItem->setThreadLevel2Receive(threadLevel2Receive);

        spdlog::debug("{}: [Device tread] Level II Read thread created.",
                      pDevItem->getName().c_str());

        // Just sit and wait until the end of the world as we know it...
        while (!pDevItem->isQuit()) {
            sleep(1);
        }

        spdlog::debug("{}: [Device tread] Level II Closing.",
                      pDevItem->getName().c_str());

        // Close channel
        pDevItem->getProcVSCPClose()(pDevItem->getOpenHandle());

        spdlog::debug("{}: [Device tread] Level II Closed.",
                      pDevItem->getName().c_str());

        pDevItem->setQuit(true);
        pthread_join(pDevItem->getThreadLevel2Write(), NULL);
        pthread_join(pDevItem->getThreadLevel2Receive(), NULL);

        // Unload dll
        dlclose(hdll);

        spdlog::debug("{}: [Device tread] Level II Done waiting for threads.",
                      pDevItem->getName().c_str());
    }

    // Remove messages in the client queues
    pObj->getClientList().removeClient(pClientItem);
    // removeClient() deleted the client item: drop the device's pointer to it
    pDevItem->setClientItem(NULL);
    // pthread_mutex_lock(&pObj->m_clientList.m_mutexClientItemList);
    // pObj->removeClient(pClientItem);
    // pthread_mutex_unlock(&pObj->m_clientList.m_mutexClientItemList);

    return NULL;
}

// ****************************************************************************

///////////////////////////////////////////////////////////////////////////////
// deviceLevel1ReceiveThread
//
// Read CANAL messages from a level I driver (CanalBlockingReceive), turn
// them into VSCP events (with the configured translation) and put them in
// the main receive queue.
//

void*
deviceLevel1ReceiveThread(void* pData)
{
    canalMsg msg;
    // Level1MsgOutList::compatibility_iterator nodeLevel1;

    CDeviceItem* pDevItem = (CDeviceItem*)pData;
    if (NULL == pDevItem) {
        spdlog::error(
          "deviceLevel1ReceiveThread quitting due to NULL DevItem object.");
        return NULL;
    }

    // Blocking receive method must have been found
    if (NULL == pDevItem->getProcCanalBlockingReceive()) {
        return NULL;
    }

    while (!pDevItem->isQuit()) {

        if (CANAL_ERROR_SUCCESS ==
            pDevItem->getProcCanalBlockingReceive()(pDevItem->getOpenHandle(),
                                                    &msg,
                                                    500)) {

            // There must be room in the receive queue
            if (true/*pDevItem->getControlObject()
                  ->getMaxItemsInClientReceiveQueue() >
                pDevItem->getControlObject()
                  ->getClientList()
                  .getOutputQueueSize()*/) {

                vscpEvent* pvscpEvent = new vscpEvent;
                if (NULL != pvscpEvent) {

                    memset(pvscpEvent, 0, sizeof(vscpEvent));

                    // Set driver GUID if set
                    /*if ( pDevItem->m_interface_guid.isNULL()
                    ) { pDevItem->m_interface_guid.writeGUID(
                    pvscpEvent->GUID );
                    }
                    else {
                        // If no driver GUID set use interface GUID
                        pDevItem->m_guid.writeGUID(
                    pvscpEvent->GUID );
                    }*/

                    // Convert CANAL message to VSCP event
                    vscp_convertCanalToEvent(
                      pvscpEvent,
                      &msg,
                      (unsigned char*)pDevItem->getClientItem()
                        ->getInterfaceGUID()
                        .getGUID());

                    pvscpEvent->obid = pDevItem->getClientItem()->getClientID();

                    // The event now has the GUID of the interface (the
                    // driver's "guid" from the configuration, or the server
                    // GUID and the client id when that is empty) with the
                    // nickname of the node in the last byte. (Code here used
                    // to write an empty cguid into the event -
                    // cguid::writeGUID writes to the array - so every event
                    // got a zero GUID.)

                    // =========================================================
                    //                   Outgoing translations
                    // =========================================================

                    // Level I measurement events to Level II measurement float
                    if (pDevItem->getTranslation() &
                        VSCP_DRIVER_OUT_TR_M1_M2F) {
                        vscp_convertLevel1MeasurementToLevel2Double(pvscpEvent);
                    }

                    // Level I measurement events to Level II measurement string
                    if (pDevItem->getTranslation() &
                        VSCP_DRIVER_OUT_TR_M1_M2S) {
                        vscp_convertLevel1MeasurementToLevel2String(pvscpEvent);
                    }

                    // Level I events to Level I over Level II events
                    if (pDevItem->getTranslation() &
                        VSCP_DRIVER_OUT_TR_ALL_L2) {
                        pvscpEvent->vscp_class += 512;
                        uint8_t* p = new uint8_t[16 + pvscpEvent->sizeData];
                        if (NULL != p) {
                            memset(p, 0, 16 + pvscpEvent->sizeData);
                            memcpy(p + 16,
                                   pvscpEvent->pdata,
                                   pvscpEvent->sizeData);
                            pvscpEvent->sizeData += 16;
                            delete[] pvscpEvent->pdata;
                            pvscpEvent->pdata = p;
                        }
                    }

                    if (!pDevItem->getControlObject()
                           ->getClientList()
                           .enqueueReceiveEvent(
                             pvscpEvent)) {
                        vscp_deleteEvent_v2(&pvscpEvent);
                    }
                }
            }
        }
    }

    return NULL;
}

// ****************************************************************************

///////////////////////////////////////////////////////////////////////////////
// deviceLevel1WriteThread
//
// Write the events in the driver client's send queue to a level I driver
// (CanalBlockingSend). An event is removed from the queue only when it was
// sent, could not be converted to CANAL, or is a level II event; a failed
// send is retried.
//

void*
deviceLevel1WriteThread(void* pData)
{
    // Level1MsgOutList::compatibility_iterator nodeLevel1;

    CDeviceItem* pDevItem = (CDeviceItem*)pData;
    if (NULL == pDevItem) {
        spdlog::error(
          "deviceLevel1WriteThread quitting due to NULL DevItem object.");
        return NULL;
    }

    // Blocking send method must have been found
    if (NULL == pDevItem->getProcCanalBlockingSend())
        return NULL;

    while (!pDevItem->isQuit()) {

        // Wait until there is something to send
        CClientItem* pClientItem = pDevItem->getClientItem();
        if ((-1 == pClientItem->waitForSendQueueEvent(500)) &&
            errno == ETIMEDOUT) {
            continue;
        }

        // Look at the first event; it is taken out of the queue only when it
        // has been handled, so a failed send is retried
        vscpEvent* pev = pClientItem->getEventFromSendQueue(false);
        if (NULL != pev) {

            // Throw away a Level II event on a Level I interface
            if ((CClientItem::CLIENT_ITEM_INTERFACE_TYPE_DRIVER_LEVEL1 ==
                 pClientItem->getInterfaceType()) &&
                (pev->vscp_class > 512)) {
                pev = pClientItem->getEventFromSendQueue(true);
                vscp_deleteEvent_v2(&pev);
                continue;
            }

            canalMsg msg;
            if (!vscp_convertEventToCanal(&msg, pev)) {
                // Can not be sent: drop it (before, the event was freed and
                // then the unconverted message was sent and the event freed
                // a second time)
                spdlog::error(
                  "deviceLevel1WriteThread - vscp_convertEventToCanal failed");
                pev = pClientItem->getEventFromSendQueue(true);
                vscp_deleteEvent_v2(&pev);
                continue;
            }

            if (CANAL_ERROR_SUCCESS ==
                pDevItem->getProcCanalBlockingSend()(pDevItem->getOpenHandle(),
                                                     &msg,
                                                     300)) {
                // Sent: remove it from the queue and free it. (The test was
                // inverted: a sent event was logged as failed, and a failed
                // one was dropped without being freed.) vscp_deleteEvent()
                // frees only the data, vscp_deleteEvent_v2() the event too.
                pev = pClientItem->getEventFromSendQueue(true);
                vscp_deleteEvent_v2(&pev);
            }
            else {
                // Give it another try
                spdlog::trace("deviceLevel1WriteThread - "
                              "m_proc_CanalBlockingSend failed, will retry");
                continue;
            }

        } // events in queue

    } // while

    return NULL;
}

//-----------------------------------------------------------------------------
//                               L e v e l  I I
//-----------------------------------------------------------------------------

///////////////////////////////////////////////////////////////////////////////
// deviceLevel2ReceiveThread
//
//  Read events from a level II driver (VSCPRead, with a timeout) and put them in
//  the main receive queue.
//

void*
deviceLevel2ReceiveThread(void* pData)
{
    vscpEvent* pev;

    CDeviceItem* pDevItem = (CDeviceItem*)pData;
    if (NULL == pDevItem) {
        spdlog::error(
          "deviceLevel2ReceiveThread quitting due to NULL DevItem object.");
        return NULL;
    }

    int rv;
    while (!pDevItem->isQuit()) {

        pev = new vscpEvent;
        if (NULL == pev)
            continue;
        rv = pDevItem->getProcVSCPRead()(pDevItem->getOpenHandle(), pev, 500);

        if ((CANAL_ERROR_SUCCESS != rv) || (NULL == pev)) {
            delete pev;
            continue;
        }

        // Identify ourselves
        pev->obid = pDevItem->getClientItem()->getClientID();

        // If timestamp is zero we set it here
        if (0 == pev->timestamp) {
            pev->timestamp = vscp_makeTimeStamp();
        }

        // If no GUID is set,
        //      - Set driver GUID if define
        //      - Set interface GUID if no driver GUID defined.

        uint8_t ifguid[16];

        // Save nickname
        uint8_t nickname_msb = pev->GUID[14];
        uint8_t nickname_lsb = pev->GUID[15];

        // Set if to use
        memcpy(ifguid, pev->GUID, 16);
        ifguid[14] = 0;
        ifguid[15] = 0;

        // If if is set to zero use interface id
        if (vscp_isGUIDEmpty(ifguid)) {

            // Set driver GUID if set
            if (!pDevItem->getInterfaceGUID().isNULL()) {
                pDevItem->getInterfaceGUID().writeGUID(pev->GUID);
            }
            else {
                // If no driver GUID set use interface GUID
                pDevItem->getClientItem()->getInterfaceGUID().writeGUID(
                  pev->GUID);
            }

            // Preserve nickname
            pev->GUID[14] = nickname_msb;
            pev->GUID[15] = nickname_lsb;
        }

        // There must be room in the receive queue
        if (!pDevItem->getControlObject()->getClientList().enqueueReceiveEvent(
              pev)) {
            vscp_deleteEvent_v2(&pev);
        }
    }

    return NULL;
}

// ****************************************************************************

///////////////////////////////////////////////////////////////////////////////
// deviceLevel2WriteThread
//
//  Write the events in the driver client's send queue to a level II driver
//  (VSCPWrite); a written event is removed from the queue and freed.
//

void*
deviceLevel2WriteThread(void* pData)
{
    CDeviceItem* pDevItem = (CDeviceItem*)pData;
    if (NULL == pDevItem) {
        spdlog::error(
          "deviceLevel2WriteThread quitting due to NULL DevItem object.");
        return NULL;
    }

    CClientItem* pClientItem = pDevItem->getClientItem();

    while (!pDevItem->isQuit()) {

        // Wait until there is something to send
        if ((-1 == pClientItem->waitForSendQueueEvent(500)) &&
            errno == ETIMEDOUT) {
            continue;
        }

        vscpEvent* pev = pClientItem->getEventFromSendQueue(false);
        if (NULL != pev) {
            if (CANAL_ERROR_SUCCESS ==
                pDevItem->getProcVSCPWrite()(pDevItem->getOpenHandle(),
                                             pev,
                                             300)) {

                // Written: remove it from the queue and free it (it was
                // removed but never freed, so every event written to a
                // level II driver leaked)
                pev = pClientItem->getEventFromSendQueue(true);
                vscp_deleteEvent_v2(&pev);
            }
            else {
                // Give it another try
                // pDevItem->getControlObject()
                //   ->getClientList()
                //   .notifyOutputQueueEvent();
                spdlog::trace("deviceLevel2WriteThread - Failed to write event (blocking), will retry");
                continue;
            }

        } // events in queue

    } // while

    return NULL;
}
