#pragma once
// Closes SDK gaps; must come after windows.h/winternl.h and after shlobj.h.
#include <windows.h>
#include <winternl.h>

// SYSTEM_CODEINTEGRITY_INFORMATION only exists in the WDK, not the user-mode SDK.
typedef struct _PJ_CODEINTEGRITY_INFO {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} PJ_CODEINTEGRITY_INFO;

#ifndef CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
#define CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED 0x00000020
#endif

#define PJ_SCI_CLASS ((SYSTEM_INFORMATION_CLASS)103)

// shlobj.h already typedefs QUERY_USER_NOTIFICATION_STATE. The QUNS_* names are
// enumerators, not macros, so an #ifndef guard on them is always true and the
// typedef collides with the SDK. Do not redefine it here.
