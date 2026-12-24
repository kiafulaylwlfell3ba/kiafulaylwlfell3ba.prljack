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

// Fallback in case the toolchain lacks the QUNS enum.
#ifndef QUNS_RUNNING_D3D_FULL_SCREEN
typedef enum _PJ_QUNS {
    QUNS_NOT_PRESENT = 1, QUNS_BUSY = 2, QUNS_RUNNING_D3D_FULL_SCREEN = 3,
    QUNS_PRESENTATION_MODE = 4, QUNS_ACCEPTS_NOTIFICATIONS = 5,
    QUNS_QUIET_TIME = 6, QUNS_APP = 7
} QUERY_USER_NOTIFICATION_STATE;
#endif
