// version.h
//
// Version of vscpd. MAJOR.MINOR is the year and month, PATCH the number of
// first-parent commits; scripts/scripts/update-version.sh sets them (CI does
// this on every push).
//

#ifndef VSCPD_VERSION_H
#define VSCPD_VERSION_H

#define VSCPD_VERSION_MAJOR 27
#define VSCPD_VERSION_MINOR 01

#define VSCPD_VERSION_PATCH 210

#define VSCPD_VERSION_STRING "27.01.210"
#define VSCPD_DISPLAY_VERSION "Version: 27.01.210"


#define VSCPD_COPYRIGHT \
	"Copyright (C) 2000-2027 Ake Hedman and contributors, the VSCP project, " \
	"https://www.vscp.org"

#endif // VSCPD_VERSION_H
