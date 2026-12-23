#pragma once
#include <windows.h>
#include <string>

enum DrvTrust { T_UNSIGNED = 0, T_CROSS = 1, T_ATTEST = 2 };

struct ByovdDrv {
    const wchar_t* file;
    const wchar_t* svc;
    const wchar_t* device;
    DWORD ioctlRead;
    DWORD ioctlWrite;
    DrvTrust trust;
};

extern const ByovdDrv* g_byovd;
extern bool g_hvci, g_policy, g_blocklist;

bool  DrvSignatureClass(const std::wstring& path, DrvTrust* out);
bool  ByovdPreflight();
bool  ShouldLoadDriver();
bool  ByovdLoad(const std::wstring& dir);
bool  ByovdAttachWait(DWORD ms);
void  ByovdUnload();
bool  KRead(ULONGLONG addr, void* buf, DWORD len);
bool  KWrite(ULONGLONG addr, const void* buf, DWORD len);
bool  KCioOff();
bool  KProtectPid(DWORD pid, const wchar_t* image);
bool  KUnprotectPid(DWORD pid, const wchar_t* image);
ULONGLONG KBase();
bool  KUnlinkCallbacks();
bool  KUnloadDriverByName(const wchar_t* name);
int   KFltUnregister(const wchar_t* name);
bool  VbsOff();