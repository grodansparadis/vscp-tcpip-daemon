// measurement-command.h
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

// The MEASUREMENT (M) command of the TCP/IP link interface: a measurement
// event from a value in plain text, so a client does not have to encode the
// data bytes of the measurement classes itself.
//

#ifndef VSCPD_MEASUREMENT_COMMAND_H
#define VSCPD_MEASUREMENT_COMMAND_H

#include <string>
#include <vscp.h>

/*!
  Build a measurement event from the arguments of a MEASUREMENT command:

    class,type,value[,unit][,index][,zone][,subzone][,guid][,timestamp_ns]

  The class decides the encoding (see docs/tcpip_link_commands.md):
  10-14 signed integer or float32, 60-64 float64, 65-69 and 85-89
  normalized integer, 70-74 float32, 1040 numeric text, 1060 float64.
  Every field is checked. Integer and normalized values must fit exactly
  (no rounding); floating point values are rounded to float32 or float64,
  and refused if they overflow or underflow to zero.

  @param arguments The text after the command word
  @param interfaceGuid The client's interface GUID, used when no GUID or
                       "-" is given
  @param event Receives the event (with the current time unless a
               timestamp is given: nanoseconds or @YYYY-MM-DDTHH:MM:SS[.f]Z)
  @return false if the arguments are invalid
*/
bool parseMeasurementCommand(const std::string& arguments,
                             const uint8_t* interfaceGuid,
                             vscpEventEx& event);

#endif
