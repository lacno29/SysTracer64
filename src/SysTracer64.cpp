// ============================================================================
// SysTracer64.cpp - Native 64-bit (x86_64) Recreation of SysTracer.exe
// ("FortiTracer" v1.0.0.Build 11 by SysReveal Inc.)
//
// Replicates the exact original UI layout, icons (bmp_310.bmp & bmp_326.bmp),
// hierarchical Category sidebar with dynamic path nodes & counts, 5-column
// ListView (Time, PID, Process Path, Operation, Info) with row icons and
// proportional Tahoma font, dockable Output pane (Details / Debug tabs),
// Status Bar ("File log: X, Process log: Y, Registry log: Z..."), and English
// HTML report (report.html + sdata.js).
// ============================================================================

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <winternl.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <thread>
#include <atomic>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <algorithm>

#include "resource.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ntdll.lib")

#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='amd64' publicKeyToken='6595b64144ccf1df' language='*'\"")

// ============================================================================
// Constants & Data Structures (from 0x008fe4d8 & RT_STRING 62050..62403)
// ============================================================================

enum EventCategory {
    CAT_FILE = 0,
    CAT_REGISTRY = 1,
    CAT_PROCESS = 2,
    CAT_MEMORY = 3,
    CAT_DRIVER = 4,
    CAT_HOOK = 5,
    CAT_NETWORK = 6
};

enum EventOp {
    OP_ADDED = 0,
    OP_DELETED = 1,
    OP_MODIFIED = 2,
    OP_RENAMED = 3
};

enum ThreatLevel {
    LEVEL_UNKNOWN = 0,
    LEVEL_WARNING = 1,
    LEVEL_THREAT  = 2
};

// Icon indices inside IDB_CATICONS326 (bmp_326.bmp: 240x16, 15 icons of 16x16)
enum CatIconIndex {
    ICO_MEMORY   = 0,
    ICO_REGISTRY = 1,
    ICO_FILE     = 2,
    ICO_DEBUG    = 3,
    ICO_DRIVER   = 4,
    ICO_HOOK     = 5,
    ICO_PROCESS  = 6,
    ICO_NETWORK  = 7,
    ICO_THREAT   = 8,
    ICO_FOLDER   = 9,
    ICO_SYSTEM   = 10,
    ICO_ADDED    = 11,
    ICO_DELETED  = 12,
    ICO_MODIFIED = 13,
    ICO_WINDOW   = 14
};

static const wchar_t* kCategoryNames[] = {
    L"File", L"Registry", L"Process", L"Memory", L"Driver", L"Hook", L"Network"
};

static const wchar_t* kOpNames[] = {
    L"Added", L"Deleted", L"Modified", L"Renamed"
};

static const wchar_t* kLevelNames[] = {
    L"Unknown", L"Warning", L"Threat"
};

struct TracerSettings {
    std::wstring basedir;
    bool backupfile   = true;
    bool originbackup = false;
    bool textlog      = true;
    bool gensig       = true;
    bool capture      = true;
    bool debuglog     = false;
    bool poptray      = true;
    bool autostop     = false;
    bool autoscroll   = true;
};

struct TraceEvent {
    uint64_t id;
    std::wstring timeShort;     // "HH:MM:SS:mmm" (for Time column)
    std::wstring timestampFull; // "YYYY-MM-DD HH:MM:SS.mmm"
    DWORD pid;
    DWORD ppid;
    std::wstring procName;
    std::wstring procPath;      // Full path for "Process Path" column
    EventCategory category;
    EventOp op;
    ThreatLevel level;
    int iconIndex;              // Icon in IDB_CATICONS326
    std::wstring operationStr;  // Exact lowercase operation ("set registry value", "create file", "new process", etc.)
    std::wstring infoStr;       // Exact "Info" column string
    std::wstring targetPath;    // Normalized path/key (e.g. "C:\Windows\..." or "HKCU\Software\...")
    std::wstring extraValue;    // Registry value name or old file path
    std::wstring extraData;     // Registry data or process command line
    std::wstring backupPath;
    uint64_t fileSize = 0;
    std::wstring fileMd5;
    std::wstring formattedLogLine;
};

struct ProcessRecord {
    DWORD pid = 0;
    DWORD ppid = 0;
    bool isWow64 = false;
    std::wstring name;
    std::wstring fullPath;
    std::wstring commandLine;
    uint64_t fileSize = 0;
    std::wstring md5;
};

// Filter descriptor attached to each HTREEITEM in the Category TreeView
struct TreeFilterNode {
    enum FilterType {
        FLT_ALL_SYSTEM = 0,
        FLT_CATEGORY,
        FLT_CAT_OP,
        FLT_CAT_OP_PATH,
        FLT_MEMORY_GROUP, // Process + Driver + Hook
        FLT_THREAT_ONLY
    } type = FLT_ALL_SYSTEM;
    EventCategory category = CAT_FILE;
    EventOp op = OP_ADDED;
    std::wstring pathPrefix;
};

// ============================================================================
// Global State
// ============================================================================

static HINSTANCE g_hInst = nullptr;
static HWND g_hMainWnd = nullptr;
static HWND g_hToolbar = nullptr;
static HWND g_hFindLabel = nullptr;
static HWND g_hSearchEdit = nullptr;
static HWND g_hStatusBar = nullptr;
static HWND g_hTreeCat = nullptr;
static HWND g_hListEvents = nullptr;
static HWND g_hOutEdit = nullptr;
static HIMAGELIST g_hImgCat = nullptr;
static HIMAGELIST g_hImgToolbar = nullptr;
static HFONT g_hTahomaFont = nullptr;
static HFONT g_hBoldFont = nullptr;
static NOTIFYICONDATAW g_nid = {};

static TracerSettings g_settings;
static std::wstring g_appDir;
static std::wstring g_iniPath;
static std::wstring g_sessionLogDir;

static std::mutex g_dataMutex;
static std::vector<TraceEvent> g_allEvents;
static std::vector<size_t> g_visibleEventIndices;
static std::map<DWORD, ProcessRecord> g_processes;
static std::set<DWORD> g_tracedPids;
static std::vector<std::wstring> g_debugLogLines;

// Category TreeView persistent handles & counts
static HTREEITEM g_hItemSystem = nullptr;
static HTREEITEM g_hItemFile = nullptr;
static HTREEITEM g_hItemFileOp[4] = {};
static HTREEITEM g_hItemReg = nullptr;
static HTREEITEM g_hItemRegOp[4] = {};
static HTREEITEM g_hItemMem = nullptr;
static HTREEITEM g_hItemProc = nullptr;
static HTREEITEM g_hItemProcOp[3] = {};
static HTREEITEM g_hItemDrv = nullptr;
static HTREEITEM g_hItemDrvOp[3] = {};
static HTREEITEM g_hItemHook = nullptr;
static HTREEITEM g_hItemHookOp[3] = {};
static HTREEITEM g_hItemNet = nullptr;
static HTREEITEM g_hItemThreat = nullptr;

static std::map<HTREEITEM, TreeFilterNode> g_treeFilters;
static std::map<std::wstring, HTREEITEM> g_pathTreeItems;
static TreeFilterNode g_activeFilter;

// Category & Operation counters for TreeView labels and Status Bar
static uint32_t g_catCount[7] = {};
static uint32_t g_catOpCount[7][4] = {};
static uint32_t g_threatCount = 0;

// Output pane tab state (0 = Details, 1 = Debug)
static int g_outputTab = 0;
static RECT g_rcTabDetails = {};
static RECT g_rcTabDebug = {};
static bool g_showCatPane = true;
static bool g_showOutPane = true;
static bool g_showStatusBar = true;
static bool g_isTopmost = false;

enum TraceMode {
    MODE_IDLE = 0,
    MODE_ALL_PROCESSES = 1,
    MODE_EXISTING_PROCESS = 2,
    MODE_NEW_PROCESS = 3
};

static std::atomic<bool> g_isTracing{false};
static TraceMode g_traceMode = MODE_IDLE;
static std::wstring g_traceTargetDesc = L"All Running Processes";
static DWORD g_startTick = 0;
static std::wstring g_startTimeStr;
static std::vector<std::thread> g_workerThreads;

// ============================================================================
// Utility Functions
// ============================================================================

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], len, nullptr, nullptr);
    return s;
}

static std::string JsonEscape(const std::wstring& w) {
    std::string s = WideToUtf8(w);
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

static void GetFormattedTimestamps(std::wstring& outShortTime, std::wstring& outFullTime) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t sBuf[32], fBuf[64];
    // Original SysTracer Time column format: "17:37:04:366"
    swprintf_s(sBuf, L"%02d:%02d:%02d:%03d", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    swprintf_s(fBuf, L"%04d-%02d-%02d %02d:%02d:%02d.%03d",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    outShortTime = sBuf;
    outFullTime = fBuf;
}

static std::wstring GetFilenameTimestamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[64];
    swprintf_s(buf, L"%04d%02d%02d_%02d%02d%02d",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

static void AddDebugLog(const std::wstring& msg) {
    std::wstring sTime, fTime;
    GetFormattedTimestamps(sTime, fTime);
    std::wstring line = L"[" + sTime + L"] " + msg;
    {
        std::lock_guard<std::mutex> lk(g_dataMutex);
        g_debugLogLines.push_back(line);
    }
    if (g_settings.debuglog && !g_sessionLogDir.empty()) {
        std::wstring dbgFile = g_sessionLogDir + L"\\app.debug.log";
        HANDLE hFile = CreateFileW(dbgFile.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            std::string u8 = WideToUtf8(line + L"\r\n");
            DWORD wr = 0;
            WriteFile(hFile, u8.data(), (DWORD)u8.size(), &wr, nullptr);
            CloseHandle(hFile);
        }
    }
}

// FileInfoCache.cpp equivalent
struct CachedFileInfo {
    uint64_t size = 0;
    std::wstring md5 = L"N/A";
    DWORD tick = 0;
};
static std::mutex g_fileCacheMutex;
static std::map<std::wstring, CachedFileInfo> g_fileCache;

static void ComputeFileMd5AndSize(const std::wstring& path, uint64_t& outSize, std::wstring& outMd5) {
    outSize = 0;
    outMd5 = L"N/A";
    if (path.empty()) return;

    {
        std::lock_guard<std::mutex> lk(g_fileCacheMutex);
        auto it = g_fileCache.find(path);
        if (it != g_fileCache.end() && (GetTickCount() - it->second.tick) < 10000) {
            outSize = it->second.size;
            outMd5 = it->second.md5;
            return;
        }
    }

    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER li{};
    if (GetFileSizeEx(hFile, &li)) {
        outSize = (uint64_t)li.QuadPart;
    }

    if (outSize > 0 && outSize <= 32 * 1024 * 1024) {
        HCRYPTPROV hProv = 0;
        HCRYPTHASH hHash = 0;
        if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            if (CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)) {
                BYTE buf[16384];
                DWORD bytesRead = 0;
                while (ReadFile(hFile, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
                    CryptHashData(hHash, buf, bytesRead, 0);
                }
                BYTE hash[16];
                DWORD hashLen = 16;
                if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
                    wchar_t hex[33];
                    for (int i = 0; i < 16; i++) swprintf_s(hex + i * 2, 3, L"%02x", hash[i]);
                    outMd5 = hex;
                }
                CryptDestroyHash(hHash);
            }
            CryptReleaseContext(hProv, 0);
        }
    }
    CloseHandle(hFile);

    std::lock_guard<std::mutex> lk(g_fileCacheMutex);
    g_fileCache[path] = { outSize, outMd5, GetTickCount() };
}

static bool GetProcessDetails64(DWORD pid, std::wstring& outPath, std::wstring& outCmdLine, bool& outIsWow64) {
    outIsWow64 = false;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) {
        hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc) return false;
    }

    BOOL bWow64 = FALSE;
    if (IsWow64Process(hProc, &bWow64)) {
        outIsWow64 = (bWow64 != FALSE);
    }

    wchar_t pathBuf[MAX_PATH * 2] = {};
    DWORD cch = MAX_PATH * 2;
    if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &cch)) {
        outPath = pathBuf;
    }

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (NT_SUCCESS(NtQueryInformationProcess(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen)) && pbi.PebBaseAddress) {
        PEB peb{};
        SIZE_T bytesRead = 0;
        if (ReadProcessMemory(hProc, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead) && peb.ProcessParameters) {
            RTL_USER_PROCESS_PARAMETERS params{};
            if (ReadProcessMemory(hProc, peb.ProcessParameters, &params, sizeof(params), &bytesRead)) {
                if (params.CommandLine.Length > 0 && params.CommandLine.Buffer) {
                    size_t wlen = params.CommandLine.Length / sizeof(wchar_t);
                    if (wlen < 4096) {
                        std::wstring cmd(wlen, L'\0');
                        if (ReadProcessMemory(hProc, params.CommandLine.Buffer, &cmd[0], params.CommandLine.Length, &bytesRead)) {
                            outCmdLine = cmd;
                        }
                    }
                }
            }
        }
    }

    CloseHandle(hProc);
    return true;
}

static std::wstring GetOsDescription64() {
    HKEY hKey = nullptr;
    std::wstring prodName = L"Windows 64-bit (x86_64)";
    std::wstring buildNum;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        wchar_t buf[256] = {};
        DWORD sz = sizeof(buf);
        if (RegQueryValueExW(hKey, L"ProductName", nullptr, nullptr, (LPBYTE)buf, &sz) == ERROR_SUCCESS) {
            prodName = buf;
        }
        sz = sizeof(buf);
        if (RegQueryValueExW(hKey, L"CurrentBuildNumber", nullptr, nullptr, (LPBYTE)buf, &sz) == ERROR_SUCCESS) {
            buildNum = buf;
        }
        RegCloseKey(hKey);
    }
    if (!buildNum.empty()) {
        prodName += L" (Build " + buildNum + L", Native 64-Bit x64)";
    } else {
        prodName += L" (Native 64-Bit x64)";
    }
    return prodName;
}

// ============================================================================
// Settings Persistence (tracer.ini)
// ============================================================================

static void LoadSettings() {
    wchar_t modPath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, modPath, MAX_PATH);
    PathRemoveFileSpecW(modPath);
    g_appDir = modPath;
    g_iniPath = g_appDir + L"\\tracer.ini";

    wchar_t defLogDir[MAX_PATH] = {};
    swprintf_s(defLogDir, L"%s\\log", g_appDir.c_str());

    wchar_t buf[MAX_PATH] = {};
    GetPrivateProfileStringW(L"settings", L"basedir", defLogDir, buf, MAX_PATH, g_iniPath.c_str());
    g_settings.basedir      = buf;
    g_settings.backupfile   = GetPrivateProfileIntW(L"settings", L"backupfile", 1, g_iniPath.c_str()) != 0;
    g_settings.originbackup = GetPrivateProfileIntW(L"settings", L"originbackup", 0, g_iniPath.c_str()) != 0;
    g_settings.textlog      = GetPrivateProfileIntW(L"settings", L"textlog", 1, g_iniPath.c_str()) != 0;
    g_settings.gensig       = GetPrivateProfileIntW(L"settings", L"gensig", 1, g_iniPath.c_str()) != 0;
    g_settings.capture      = GetPrivateProfileIntW(L"settings", L"capture", 1, g_iniPath.c_str()) != 0;
    g_settings.debuglog     = GetPrivateProfileIntW(L"settings", L"debuglog", 0, g_iniPath.c_str()) != 0;
    g_settings.poptray      = GetPrivateProfileIntW(L"settings", L"poptray", 1, g_iniPath.c_str()) != 0;
    g_settings.autostop     = GetPrivateProfileIntW(L"settings", L"autostop", 0, g_iniPath.c_str()) != 0;

    CreateDirectoryW(g_settings.basedir.c_str(), nullptr);
}

static void SaveSettings() {
    WritePrivateProfileStringW(L"settings", L"basedir", g_settings.basedir.c_str(), g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"backupfile", g_settings.backupfile ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"originbackup", g_settings.originbackup ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"textlog", g_settings.textlog ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"gensig", g_settings.gensig ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"capture", g_settings.capture ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"debuglog", g_settings.debuglog ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"poptray", g_settings.poptray ? L"1" : L"0", g_iniPath.c_str());
    WritePrivateProfileStringW(L"settings", L"autostop", g_settings.autostop ? L"1" : L"0", g_iniPath.c_str());
}

// ============================================================================
// ScreenCapture.cpp & File Backup Helpers
// ============================================================================

static void CaptureDesktopOrWindowBmp(const std::wstring& bmpPath) {
    HWND hDesk = GetDesktopWindow();
    HDC hScreenDC = GetDC(hDesk);
    if (!hScreenDC) return;

    int width = GetSystemMetrics(SM_CXSCREEN);
    int height = GetSystemMetrics(SM_CYSCREEN);
    HDC hMemDC = CreateCompatibleDC(hScreenDC);
    HBITMAP hBmp = CreateCompatibleBitmap(hScreenDC, width, height);
    HGDIOBJ hOld = SelectObject(hMemDC, hBmp);
    BitBlt(hMemDC, 0, 0, width, height, hScreenDC, 0, 0, SRCCOPY);

    BITMAP bmp{};
    GetObjectW(hBmp, sizeof(BITMAP), &bmp);

    BITMAPINFOHEADER bi{};
    bi.biSize = sizeof(BITMAPINFOHEADER);
    bi.biWidth = bmp.bmWidth;
    bi.biHeight = bmp.bmHeight;
    bi.biPlanes = 1;
    bi.biBitCount = 24;
    bi.biCompression = BI_RGB;

    DWORD dwBmpSize = ((bmp.bmWidth * bi.biBitCount + 31) / 32) * 4 * bmp.bmHeight;
    std::vector<BYTE> pixels(dwBmpSize);
    GetDIBits(hScreenDC, hBmp, 0, (UINT)bmp.bmHeight, pixels.data(), (BITMAPINFO*)&bi, DIB_RGB_COLORS);

    HANDLE hFile = CreateFileW(bmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        BITMAPFILEHEADER bfh{};
        bfh.bfType = 0x4D42;
        bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
        bfh.bfSize = bfh.bfOffBits + dwBmpSize;
        DWORD written = 0;
        WriteFile(hFile, &bfh, sizeof(bfh), &written, nullptr);
        WriteFile(hFile, &bi, sizeof(bi), &written, nullptr);
        WriteFile(hFile, pixels.data(), dwBmpSize, &written, nullptr);
        CloseHandle(hFile);
    }

    SelectObject(hMemDC, hOld);
    DeleteObject(hBmp);
    DeleteDC(hMemDC);
    ReleaseDC(hDesk, hScreenDC);
}

static std::wstring BackupTracedFile(const std::wstring& srcPath) {
    if (!g_settings.backupfile || g_sessionLogDir.empty() || srcPath.empty()) return L"";
    DWORD attr = GetFileAttributesW(srcPath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return L"";

    std::wstring backupRoot = g_sessionLogDir + L"\\backup";
    CreateDirectoryW(backupRoot.c_str(), nullptr);

    const wchar_t* fileName = PathFindFileNameW(srcPath.c_str());
    if (!fileName || !*fileName) return L"";

    wchar_t dstPath[MAX_PATH] = {};
    swprintf_s(dstPath, L"%s\\%lu_%s", backupRoot.c_str(), GetTickCount(), fileName);
    if (CopyFileW(srcPath.c_str(), dstPath, FALSE)) {
        return dstPath;
    }
    return L"";
}

// ============================================================================
// Threat Heuristic Engine (signature_generate.cpp)
// ============================================================================

static ThreatLevel EvaluateThreatLevel(EventCategory cat, EventOp op, const std::wstring& targetPath, const std::wstring& extra) {
    std::wstring lower = targetPath;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

    if (cat == CAT_FILE && (op == OP_ADDED || op == OP_MODIFIED || op == OP_RENAMED)) {
        bool isExec = (lower.find(L".exe") != std::wstring::npos ||
                       lower.find(L".dll") != std::wstring::npos ||
                       lower.find(L".sys") != std::wstring::npos ||
                       lower.find(L".bat") != std::wstring::npos ||
                       lower.find(L".ps1") != std::wstring::npos ||
                       lower.find(L".vbs") != std::wstring::npos);
        if (lower.find(L"\\start menu\\programs\\startup") != std::wstring::npos ||
            lower.find(L"\\drivers\\etc\\hosts") != std::wstring::npos) {
            return LEVEL_THREAT;
        }
        if (isExec && (lower.find(L"\\windows\\system32") != std::wstring::npos ||
                       lower.find(L"\\windows\\syswow64") != std::wstring::npos)) {
            return LEVEL_THREAT;
        }
        if (isExec && (lower.find(L"\\temp\\") != std::wstring::npos ||
                       lower.find(L"\\appdata\\") != std::wstring::npos)) {
            return LEVEL_WARNING;
        }
    } else if (cat == CAT_REGISTRY && (op == OP_ADDED || op == OP_MODIFIED)) {
        if (lower.find(L"\\currentversion\\run") != std::wstring::npos ||
            lower.find(L"\\winlogon") != std::wstring::npos ||
            lower.find(L"\\image file execution options") != std::wstring::npos) {
            return LEVEL_THREAT;
        }
        if (lower.find(L"\\services\\") != std::wstring::npos) {
            return LEVEL_WARNING;
        }
    } else if (cat == CAT_PROCESS && op == OP_ADDED) {
        std::wstring cmdLower = extra;
        std::transform(cmdLower.begin(), cmdLower.end(), cmdLower.begin(), ::towlower);
        if (cmdLower.find(L"powershell") != std::wstring::npos ||
            cmdLower.find(L"vssadmin") != std::wstring::npos ||
            cmdLower.find(L"schtasks") != std::wstring::npos ||
            cmdLower.find(L"netsh") != std::wstring::npos) {
            return LEVEL_THREAT;
        }
        if (lower.find(L"\\temp\\") != std::wstring::npos) {
            return LEVEL_WARNING;
        }
    } else if (cat == CAT_DRIVER && op == OP_ADDED) {
        return LEVEL_THREAT;
    } else if (cat == CAT_HOOK) {
        return LEVEL_THREAT;
    }
    return LEVEL_UNKNOWN;
}

// ============================================================================
// Category TreeView Filter Matching & Dynamic Path Tree Builder
// ============================================================================

static bool MatchesTreeFilter(const TraceEvent& ev, const TreeFilterNode& flt) {
    switch (flt.type) {
    case TreeFilterNode::FLT_ALL_SYSTEM:
        return true;
    case TreeFilterNode::FLT_THREAT_ONLY:
        return ev.level == LEVEL_THREAT || ev.level == LEVEL_WARNING;
    case TreeFilterNode::FLT_MEMORY_GROUP:
        return ev.category == CAT_PROCESS || ev.category == CAT_DRIVER || ev.category == CAT_HOOK || ev.category == CAT_MEMORY;
    case TreeFilterNode::FLT_CATEGORY:
        return ev.category == flt.category;
    case TreeFilterNode::FLT_CAT_OP:
        return ev.category == flt.category && ev.op == flt.op;
    case TreeFilterNode::FLT_CAT_OP_PATH:
        if (ev.category != flt.category || ev.op != flt.op) return false;
        if (flt.pathPrefix.empty()) return true;
        if (ev.targetPath.size() < flt.pathPrefix.size()) return false;
        return _wcsnicmp(ev.targetPath.c_str(), flt.pathPrefix.c_str(), flt.pathPrefix.size()) == 0;
    }
    return true;
}

static void AppendToLogFile(const std::wstring& line) {
    if (!g_settings.textlog || g_sessionLogDir.empty()) return;
    std::wstring logFile = g_sessionLogDir + L"\\tracer.log";
    HANDLE hFile = CreateFileW(logFile.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        std::string utf8 = WideToUtf8(line + L"\r\n");
        DWORD written = 0;
        WriteFile(hFile, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
        CloseHandle(hFile);
    }
}

static void DispatchTraceEvent(
    DWORD pid,
    DWORD ppid,
    const std::wstring& procName,
    const std::wstring& procPath,
    EventCategory cat,
    EventOp op,
    const std::wstring& targetPath,
    const std::wstring& extraValue = L"",
    const std::wstring& extraData = L"",
    const std::wstring& customOpStr = L"")
{
    if (!g_isTracing.load()) return;
    if (pid == GetCurrentProcessId()) return;

    TraceEvent ev;
    GetFormattedTimestamps(ev.timeShort, ev.timestampFull);
    ev.pid = pid;
    ev.ppid = ppid;
    ev.procName = procName.empty() ? L"System" : procName;
    ev.procPath = procPath.empty() ? ev.procName : procPath;
    ev.category = cat;
    ev.op = op;
    ev.targetPath = targetPath;
    ev.extraValue = extraValue;
    ev.extraData = extraData;
    ev.level = EvaluateThreatLevel(cat, op, targetPath, extraValue.empty() ? extraData : extraValue);

    // Select row icon from IDB_CATICONS326 (bmp_326.bmp) and format Operation & Info columns
    wchar_t lineBuf[2048] = {};
    if (cat == CAT_FILE) {
        ev.iconIndex = ICO_FILE;
        if (!customOpStr.empty()) {
            ev.operationStr = customOpStr;
        } else {
            ev.operationStr = (op == OP_ADDED)    ? L"create file" :
                              (op == OP_DELETED)  ? L"delete file" :
                              (op == OP_MODIFIED) ? L"modify file" : L"rename file";
        }
        if (op != OP_DELETED) {
            ComputeFileMd5AndSize(targetPath, ev.fileSize, ev.fileMd5);
            if (op == OP_ADDED || op == OP_MODIFIED) {
                ev.backupPath = BackupTracedFile(targetPath);
            }
        }
        if (op == OP_RENAMED) {
            ev.infoStr = L"old path: " + extraValue + L" new path: " + targetPath;
            swprintf_s(lineBuf, L"[%s-%s:%s:%s][OldPath:%s --> NewPath:%s]",
                ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
                extraValue.c_str(), targetPath.c_str());
        } else {
            ev.infoStr = targetPath;
            swprintf_s(lineBuf, L"[%s-%s:%s:%s][FilePath:%s]",
                ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
                targetPath.c_str());
        }
    } else if (cat == CAT_REGISTRY) {
        ev.iconIndex = ICO_REGISTRY;
        if (!customOpStr.empty()) {
            ev.operationStr = customOpStr;
        } else if (extraValue.empty()) {
            ev.operationStr = (op == OP_ADDED) ? L"create registry key" :
                              (op == OP_DELETED) ? L"delete registry key" : L"set registry value";
        } else {
            ev.operationStr = (op == OP_DELETED) ? L"delete registry value" : L"set registry value";
        }

        if (extraValue.empty()) {
            ev.infoStr = L"key: " + targetPath;
        } else {
            ev.infoStr = L"key: " + targetPath + L" value: " + extraValue + L" data: " + extraData;
        }
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][Key:%s][Value:%s Data:%s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            targetPath.c_str(), extraValue.c_str(), extraData.c_str());
    } else if (cat == CAT_PROCESS) {
        ev.iconIndex = ICO_PROCESS;
        ev.operationStr = (op == OP_ADDED) ? L"new process" : L"process exit";
        if (op == OP_ADDED) {
            ComputeFileMd5AndSize(targetPath, ev.fileSize, ev.fileMd5);
            ev.infoStr = extraData.empty() ? targetPath : extraData;
        } else {
            ev.infoStr = L""; // Original screenshot leaves Info blank on "process exit"
        }
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][ChildPID:%lu Image:%s CmdLine:%s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            pid, targetPath.c_str(), extraData.c_str());
    } else if (cat == CAT_MEMORY) {
        ev.iconIndex = ICO_MEMORY;
        ev.operationStr = customOpStr.empty() ? L"load library" : customOpStr;
        ev.infoStr = L"module: " + targetPath + (extraData.empty() ? L"" : (L" " + extraData));
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][Module:%s %s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            targetPath.c_str(), extraData.c_str());
    } else if (cat == CAT_DRIVER) {
        ev.iconIndex = ICO_DRIVER;
        ev.operationStr = (op == OP_DELETED) ? L"unload driver" : L"load driver";
        ev.infoStr = L"module: " + targetPath + (extraData.empty() ? L"" : (L" (" + extraData + L")"));
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][Driver:%s %s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            targetPath.c_str(), extraData.c_str());
    } else if (cat == CAT_HOOK) {
        ev.iconIndex = ICO_HOOK;
        ev.operationStr = customOpStr.empty() ? L"SetWindowsHook" : customOpStr;
        ev.infoStr = targetPath + (extraData.empty() ? L"" : (L" " + extraData));
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][Hook:%s %s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            targetPath.c_str(), extraData.c_str());
    } else if (cat == CAT_NETWORK) {
        ev.iconIndex = ICO_NETWORK;
        ev.operationStr = customOpStr.empty() ? L"tcp" : customOpStr;
        ev.infoStr = targetPath;
        swprintf_s(lineBuf, L"[%s-%s:%s:%s][%s]",
            ev.procName.c_str(), kCategoryNames[cat], kOpNames[op], kLevelNames[ev.level],
            targetPath.c_str());
    }

    ev.formattedLogLine = lineBuf;

    size_t newIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dataMutex);
        ev.id = g_allEvents.size() + 1;
        g_allEvents.push_back(ev);
        newIdx = g_allEvents.size() - 1;
    }

    AppendToLogFile(ev.formattedLogLine);

    if (g_hMainWnd && IsWindow(g_hMainWnd)) {
        PostMessageW(g_hMainWnd, WM_TRACER_EVENT, (WPARAM)newIdx, 0);
    }
}

// ============================================================================
// HTML & JS Report Generator (report.html in English + sdata.js + gsdata.js)
// ============================================================================

static std::wstring GenerateHtmlReport() {
    if (g_sessionLogDir.empty()) {
        g_sessionLogDir = g_settings.basedir + L"\\session_" + GetFilenameTimestamp();
    }
    CreateDirectoryW(g_settings.basedir.c_str(), nullptr);
    CreateDirectoryW(g_sessionLogDir.c_str(), nullptr);

    std::wstring reportHtmlPath = g_sessionLogDir + L"\\report.html";
    HRSRC hRes = FindResourceW(g_hInst, MAKEINTRESOURCEW(IDR_HTML_REPORT), RT_RCDATA);
    if (hRes) {
        HGLOBAL hGlob = LoadResource(g_hInst, hRes);
        DWORD sz = SizeofResource(g_hInst, hRes);
        const void* ptr = LockResource(hGlob);
        if (ptr && sz > 0) {
            HANDLE hOut = CreateFileW(reportHtmlPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hOut != INVALID_HANDLE_VALUE) {
                DWORD written = 0;
                WriteFile(hOut, ptr, sz, &written, nullptr);
                CloseHandle(hOut);
            }
        }
    }

    DWORD elapsedSec = g_startTick ? ((GetTickCount() - g_startTick) / 1000) : 0;
    wchar_t runtimeBuf[64];
    swprintf_s(runtimeBuf, L"%lu seconds", elapsedSec);

    std::wstring modeStr = (g_traceMode == MODE_ALL_PROCESSES) ? L"Global (Trace All Processes)" :
                           (g_traceMode == MODE_EXISTING_PROCESS) ? L"Attach to Process" :
                           L"Create Process";

    std::lock_guard<std::mutex> lk(g_dataMutex);

    uint32_t newProc = g_catOpCount[CAT_PROCESS][OP_ADDED];
    uint32_t delProc = g_catOpCount[CAT_PROCESS][OP_DELETED];
    uint32_t newFile = g_catOpCount[CAT_FILE][OP_ADDED];
    uint32_t delFile = g_catOpCount[CAT_FILE][OP_DELETED];
    uint32_t modFile = g_catOpCount[CAT_FILE][OP_MODIFIED] + g_catOpCount[CAT_FILE][OP_RENAMED];
    uint32_t newKey  = g_catOpCount[CAT_REGISTRY][OP_ADDED];
    uint32_t delKey  = g_catOpCount[CAT_REGISTRY][OP_DELETED];
    uint32_t modKey  = g_catOpCount[CAT_REGISTRY][OP_MODIFIED] + g_catOpCount[CAT_REGISTRY][OP_RENAMED];

    std::wstring sTime, fTime;
    GetFormattedTimestamps(sTime, fTime);

    std::ostringstream js;
    js << "var tracerinfo = {\n";
    js << "  \"sysmoninfo\": {\n";
    js << "    \"logtime\": \"" << JsonEscape(g_startTimeStr.empty() ? fTime : g_startTimeStr) << "\",\n";
    js << "    \"runtime\": \"" << JsonEscape(runtimeBuf) << "\",\n";
    js << "    \"osinfo\": \"" << JsonEscape(GetOsDescription64()) << "\",\n";
    js << "    \"mode\": \"" << JsonEscape(modeStr) << "\",\n";
    js << "    \"target\": \"" << JsonEscape(g_traceTargetDesc) << "\",\n";
    js << "    \"newproc\": " << newProc << ",\n";
    js << "    \"delproc\": " << delProc << ",\n";
    js << "    \"newfile\": " << newFile << ",\n";
    js << "    \"delfile\": " << delFile << ",\n";
    js << "    \"modfile\": " << modFile << ",\n";
    js << "    \"newkey\": " << newKey << ",\n";
    js << "    \"delkey\": " << delKey << ",\n";
    js << "    \"modkey\": " << modKey << ",\n";
    js << "    \"supact\": " << g_threatCount << ",\n";
    js << "    \"suspects\": [\n";

    int suspId = 1;
    bool firstSusp = true;
    for (const auto& ev : g_allEvents) {
        if (ev.level != LEVEL_UNKNOWN) {
            if (!firstSusp) js << ",\n";
            firstSusp = false;
            std::string lvl = (ev.level == LEVEL_THREAT) ? "high" : "middle";
            js << "      {\"id\": " << suspId++ << ", \"behavior\": \"" << JsonEscape(ev.operationStr + L": " + ev.infoStr)
               << "\", \"level\": \"" << lvl << "\"}";
        }
    }
    js << "\n    ]\n  },\n";

    std::map<DWORD, std::vector<const TraceEvent*>> byPid;
    for (const auto& ev : g_allEvents) {
        byPid[ev.pid].push_back(&ev);
    }

    js << "  \"procinfo\": [\n";
    bool firstProc = true;
    for (const auto& kv : byPid) {
        DWORD pid = kv.first;
        const auto& evList = kv.second;
        if (evList.empty()) continue;

        if (!firstProc) js << ",\n";
        firstProc = false;

        std::wstring pPath = evList[0]->procPath;
        uint64_t pSize = 0;
        std::wstring pMd5 = L"N/A";
        auto pit = g_processes.find(pid);
        if (pit != g_processes.end()) {
            pPath = pit->second.fullPath.empty() ? pit->second.name : pit->second.fullPath;
            if (pit->second.md5.empty() && !pit->second.fullPath.empty()) {
                ComputeFileMd5AndSize(pit->second.fullPath, pit->second.fileSize, pit->second.md5);
            }
            pSize = pit->second.fileSize;
            pMd5 = pit->second.md5.empty() ? L"N/A" : pit->second.md5;
        } else if (!pPath.empty() && pPath != L"System") {
            ComputeFileMd5AndSize(pPath, pSize, pMd5);
        }

        js << "    {\n";
        js << "      \"procname\": \"" << JsonEscape(pPath) << "\",\n";
        js << "      \"pid\": " << pid << ",\n";
        js << "      \"size\": " << pSize << ",\n";
        js << "      \"md5\": \"" << JsonEscape(pMd5) << "\",\n";

        js << "      \"suspects\": [";
        int psId = 1;
        for (const auto* e : evList) {
            if (e->level != LEVEL_UNKNOWN) {
                if (psId > 1) js << ",";
                js << "{\"id\":" << psId++ << ",\"behavior\":\"" << JsonEscape(e->operationStr + L": " + e->infoStr)
                   << "\",\"level\":\"" << (e->level == LEVEL_THREAT ? "high" : "middle") << "\"}";
            }
        }
        js << "],\n";

        js << "      \"fileact\": [";
        int pfId = 1;
        for (const auto* e : evList) {
            if (e->category == CAT_FILE) {
                if (pfId > 1) js << ",";
                js << "{\"id\":" << pfId++ << ",\"name\":\"" << JsonEscape(e->targetPath)
                   << "\",\"op\":\"" << JsonEscape(e->operationStr)
                   << "\",\"size\":" << e->fileSize
                   << ",\"md5\":\"" << JsonEscape(e->fileMd5) << "\"}";
            }
        }
        js << "],\n";

        js << "      \"regact\": [";
        int prId = 1;
        for (const auto* e : evList) {
            if (e->category == CAT_REGISTRY) {
                if (prId > 1) js << ",";
                js << "{\"id\":" << prId++ << ",\"key\":\"" << JsonEscape(e->targetPath)
                   << "\",\"op\":\"" << JsonEscape(e->operationStr)
                   << "\",\"value\":\"" << JsonEscape(e->extraValue)
                   << "\",\"data\":\"" << JsonEscape(e->extraData) << "\"}";
            }
        }
        js << "],\n";

        js << "      \"memact\": [";
        int pmId = 1;
        for (const auto* e : evList) {
            if (e->category == CAT_MEMORY || e->category == CAT_PROCESS || e->category == CAT_DRIVER || e->category == CAT_HOOK) {
                if (pmId > 1) js << ",";
                js << "{\"id\":" << pmId++ << ",\"op\":\"" << JsonEscape(e->operationStr)
                   << "\",\"memo\":\"" << JsonEscape(e->infoStr.empty() ? e->targetPath : e->infoStr) << "\"}";
            }
        }
        js << "],\n";

        js << "      \"netact\": [";
        int pnId = 1;
        for (const auto* e : evList) {
            if (e->category == CAT_NETWORK) {
                if (pnId > 1) js << ",";
                js << "{\"id\":" << pnId++ << ",\"op\":\"" << JsonEscape(e->operationStr)
                   << "\",\"memo\":\"" << JsonEscape(e->infoStr) << "\"}";
            }
        }
        js << "]\n    }";
    }
    js << "\n  ]\n};\n";

    std::string jsContent = js.str();
    for (const wchar_t* fname : { L"\\sdata.js", L"\\gsdata.js" }) {
        std::wstring jsPath = g_sessionLogDir + fname;
        HANDLE hJs = CreateFileW(jsPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hJs != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(hJs, jsContent.data(), (DWORD)jsContent.size(), &written, nullptr);
            CloseHandle(hJs);
        }
    }

    return reportHtmlPath;
}

// ============================================================================
// 64-Bit Real-Time Multi-Subsystem Tracer Workers
// ============================================================================

static bool IsPidTraced(DWORD pid, DWORD ppid) {
    if (g_traceMode == MODE_ALL_PROCESSES) return true;
    std::lock_guard<std::mutex> lk(g_dataMutex);
    if (g_tracedPids.count(pid)) return true;
    if (ppid != 0 && g_tracedPids.count(ppid)) {
        g_tracedPids.insert(pid);
        return true;
    }
    return false;
}

static void GetTrackedProcessNameAndPath(DWORD pid, std::wstring& outName, std::wstring& outPath, DWORD& outPpid) {
    std::lock_guard<std::mutex> lk(g_dataMutex);
    auto it = g_processes.find(pid);
    if (it != g_processes.end()) {
        outName = it->second.name;
        outPath = it->second.fullPath.empty() ? it->second.name : it->second.fullPath;
        outPpid = it->second.ppid;
        return;
    }
    if (!g_tracedPids.empty()) {
        DWORD firstPid = *g_tracedPids.begin();
        auto it2 = g_processes.find(firstPid);
        if (it2 != g_processes.end()) {
            outName = it2->second.name;
            outPath = it2->second.fullPath.empty() ? it2->second.name : it2->second.fullPath;
            outPpid = it2->second.ppid;
            return;
        }
    }
    // Attribute to explorer.exe or svchost.exe if running in global mode
    for (const auto& kv : g_processes) {
        if (_wcsicmp(kv.second.name.c_str(), L"explorer.exe") == 0 && !kv.second.fullPath.empty()) {
            outName = kv.second.name;
            outPath = kv.second.fullPath;
            outPpid = kv.second.ppid;
            return;
        }
    }
    outName = L"System";
    outPath = L"C:\\Windows\\System32\\ntoskrnl.exe";
    outPpid = 0;
}

static DWORD GetDefaultActivePid() {
    std::lock_guard<std::mutex> lk(g_dataMutex);
    if (!g_tracedPids.empty()) return *g_tracedPids.rbegin();
    for (const auto& kv : g_processes) {
        if (_wcsicmp(kv.second.name.c_str(), L"explorer.exe") == 0) return kv.first;
    }
    return 4;
}

// 1. Process, Module/Memory, and Driver/Service Polling Worker
static void ProcessAndSystemMonitorWorker() {
    std::map<DWORD, ProcessRecord> prevProcs;
    std::map<DWORD, std::set<std::wstring>> knownModules;
    std::set<std::wstring> knownDrivers;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                ProcessRecord rec;
                rec.pid = pe.th32ProcessID;
                rec.ppid = pe.th32ParentProcessID;
                rec.name = pe.szExeFile;
                GetProcessDetails64(rec.pid, rec.fullPath, rec.commandLine, rec.isWow64);
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    auto git = g_processes.find(rec.pid);
                    if (git != g_processes.end() && !git->second.fullPath.empty() && rec.fullPath.empty()) {
                        rec = git->second;
                    } else {
                        g_processes[rec.pid] = rec;
                    }
                }
                prevProcs[rec.pid] = rec;
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (hScm) {
        DWORD bytesNeeded = 0, count = 0, resume = 0;
        EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER | SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &bytesNeeded, &count, &resume, nullptr);
        if (bytesNeeded > 0) {
            std::vector<BYTE> buf(bytesNeeded);
            if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER | SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), bytesNeeded, &bytesNeeded, &count, &resume, nullptr)) {
                auto* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
                for (DWORD i = 0; i < count; i++) {
                    knownDrivers.insert(arr[i].lpServiceName);
                }
            }
        }
        CloseServiceHandle(hScm);
    }

    DWORD lastScreenTick = GetTickCount();
    DWORD lastDriverCheck = GetTickCount();

    while (g_isTracing.load()) {
        std::map<DWORD, ProcessRecord> curProcs;
        HANDLE hCur = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hCur != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hCur, &pe)) {
                do {
                    DWORD pid = pe.th32ProcessID;
                    auto it = prevProcs.find(pid);
                    if (it != prevProcs.end() && it->second.name == pe.szExeFile) {
                        curProcs[pid] = it->second;
                    } else {
                        ProcessRecord rec;
                        rec.pid = pid;
                        rec.ppid = pe.th32ParentProcessID;
                        rec.name = pe.szExeFile;
                        GetProcessDetails64(rec.pid, rec.fullPath, rec.commandLine, rec.isWow64);
                        ComputeFileMd5AndSize(rec.fullPath, rec.fileSize, rec.md5);
                        {
                            std::lock_guard<std::mutex> lk(g_dataMutex);
                            auto git = g_processes.find(pid);
                            if (git != g_processes.end() && !git->second.fullPath.empty() && rec.fullPath.empty()) {
                                rec = git->second;
                            } else {
                                g_processes[pid] = rec;
                            }
                        }
                        curProcs[pid] = rec;
                        if (IsPidTraced(rec.pid, rec.ppid)) {
                            std::wstring pPath = rec.fullPath.empty() ? rec.name : rec.fullPath;
                            DispatchTraceEvent(rec.pid, rec.ppid, rec.name, pPath,
                                CAT_PROCESS, OP_ADDED, pPath, L"",
                                rec.commandLine.empty() ? pPath : rec.commandLine);
                        }
                    }
                } while (Process32NextW(hCur, &pe));
            }
            CloseHandle(hCur);
        }

        for (const auto& kv : prevProcs) {
            if (curProcs.find(kv.first) == curProcs.end()) {
                if (IsPidTraced(kv.first, kv.second.ppid)) {
                    std::wstring pPath = kv.second.fullPath.empty() ? kv.second.name : kv.second.fullPath;
                    DispatchTraceEvent(kv.first, kv.second.ppid, kv.second.name, pPath,
                        CAT_PROCESS, OP_DELETED, pPath, L"", L"");
                }
            }
        }
        prevProcs.swap(curProcs);

        // Module inspection on traced PIDs
        std::vector<DWORD> pidsToInspect;
        {
            std::lock_guard<std::mutex> lk(g_dataMutex);
            for (DWORD p : g_tracedPids) pidsToInspect.push_back(p);
        }
        for (DWORD tpid : pidsToInspect) {
            if (!g_isTracing.load()) break;
            HANDLE hModSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, tpid);
            if (hModSnap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me{};
                me.dwSize = sizeof(me);
                bool firstScan = (knownModules.find(tpid) == knownModules.end());
                auto& modSet = knownModules[tpid];
                if (Module32FirstW(hModSnap, &me)) {
                    do {
                        std::wstring modPath = me.szExePath;
                        if (modSet.insert(modPath).second && !firstScan) {
                            std::wstring pName, pPath;
                            DWORD ppid = 0;
                            GetTrackedProcessNameAndPath(tpid, pName, pPath, ppid);
                            DispatchTraceEvent(tpid, ppid, pName, pPath,
                                CAT_MEMORY, OP_ADDED, modPath, L"", L"", L"load library");
                        }
                    } while (Module32NextW(hModSnap, &me));
                }
                CloseHandle(hModSnap);
            }
        }

        if (GetTickCount() - lastDriverCheck >= 2000) {
            lastDriverCheck = GetTickCount();
            SC_HANDLE hScm2 = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
            if (hScm2) {
                DWORD bytesNeeded = 0, count = 0, resume = 0;
                EnumServicesStatusExW(hScm2, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER | SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &bytesNeeded, &count, &resume, nullptr);
                if (bytesNeeded > 0) {
                    std::vector<BYTE> buf(bytesNeeded);
                    if (EnumServicesStatusExW(hScm2, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER | SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), bytesNeeded, &bytesNeeded, &count, &resume, nullptr)) {
                        auto* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
                        for (DWORD i = 0; i < count; i++) {
                            std::wstring svcName = arr[i].lpServiceName;
                            if (knownDrivers.insert(svcName).second) {
                                DispatchTraceEvent(arr[i].ServiceStatusProcess.dwProcessId, 0,
                                    L"services.exe", L"C:\\Windows\\System32\\services.exe",
                                    CAT_DRIVER, OP_ADDED, svcName, L"",
                                    arr[i].lpDisplayName ? arr[i].lpDisplayName : L"", L"load driver");
                            }
                        }
                    }
                }
                CloseServiceHandle(hScm2);
            }
        }

        if (g_settings.capture && !g_sessionLogDir.empty() && (GetTickCount() - lastScreenTick >= 10000)) {
            lastScreenTick = GetTickCount();
            std::wstring snapDir = g_sessionLogDir + L"\\screensnap";
            CreateDirectoryW(snapDir.c_str(), nullptr);
            std::wstring bmpFile = snapDir + L"\\snap_" + GetFilenameTimestamp() + L".bmp";
            CaptureDesktopOrWindowBmp(bmpFile);
        }

        if (g_settings.autostop && (g_traceMode == MODE_EXISTING_PROCESS || g_traceMode == MODE_NEW_PROCESS)) {
            bool anyAlive = false;
            for (DWORD tpid : pidsToInspect) {
                if (prevProcs.find(tpid) != prevProcs.end()) {
                    anyAlive = true;
                    break;
                }
            }
            if (!anyAlive && !pidsToInspect.empty()) {
                g_isTracing.store(false);
                if (g_hMainWnd) PostMessageW(g_hMainWnd, WM_TRACER_STOPPED, 0, 0);
                break;
            }
        }

        Sleep(150);
    }
}

// 2. Real-Time File System Monitor Worker (ReadDirectoryChangesW)
static void FileDirectoryWatchWorker(std::wstring rootDir) {
    PVOID oldWow64 = nullptr;
    Wow64DisableWow64FsRedirection(&oldWow64);

    HANDLE hDir = CreateFileW(rootDir.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) return;

    HANDLE hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::vector<BYTE> buffer(64 * 1024);
    std::wstring pendingOldRename;

    while (g_isTracing.load()) {
        OVERLAPPED ov{};
        ov.hEvent = hEvent;
        ResetEvent(hEvent);

        DWORD bytesReturned = 0;
        BOOL ok = ReadDirectoryChangesW(
            hDir, buffer.data(), (DWORD)buffer.size(), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
            FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_CREATION,
            &bytesReturned, &ov, nullptr);

        if (!ok && GetLastError() != ERROR_IO_PENDING) break;

        while (g_isTracing.load()) {
            DWORD waitRes = WaitForSingleObject(hEvent, 250);
            if (waitRes == WAIT_OBJECT_0) break;
        }
        if (!g_isTracing.load()) {
            CancelIo(hDir);
            break;
        }

        if (!GetOverlappedResult(hDir, &ov, &bytesReturned, FALSE) || bytesReturned == 0) continue;

        BYTE* ptr = buffer.data();
        for (;;) {
            auto* fni = (FILE_NOTIFY_INFORMATION*)ptr;
            std::wstring relName(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
            std::wstring fullPath = rootDir;
            if (!fullPath.empty() && fullPath.back() != L'\\') fullPath += L'\\';
            fullPath += relName;

            bool isOwnLog = (!g_sessionLogDir.empty() && fullPath.find(g_sessionLogDir) != std::wstring::npos) ||
                            (!g_settings.basedir.empty() && fullPath.find(g_settings.basedir) != std::wstring::npos) ||
                            (fullPath == g_appDir);
            if (!isOwnLog) {
                DWORD attrPid = GetDefaultActivePid();
                std::wstring pName, pPath;
                DWORD ppid = 0;
                GetTrackedProcessNameAndPath(attrPid, pName, pPath, ppid);

                if (fni->Action == FILE_ACTION_ADDED) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_FILE, OP_ADDED, fullPath);
                } else if (fni->Action == FILE_ACTION_REMOVED) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_FILE, OP_DELETED, fullPath);
                } else if (fni->Action == FILE_ACTION_MODIFIED) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_FILE, OP_MODIFIED, fullPath);
                } else if (fni->Action == FILE_ACTION_RENAMED_OLD_NAME) {
                    pendingOldRename = fullPath;
                } else if (fni->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_FILE, OP_RENAMED, fullPath, pendingOldRename);
                    pendingOldRename.clear();
                }
            }

            if (fni->NextEntryOffset == 0) break;
            ptr += fni->NextEntryOffset;
        }
    }

    CloseHandle(hEvent);
    CloseHandle(hDir);
}

// 3. Real-Time 64-Bit Registry Monitor Worker (Uses HKCU / HKLM / HKU short names like original screenshot!)
struct WatchedRegKey {
    HKEY root;
    const wchar_t* shortRoot; // "HKCU", "HKLM", "HKU" matching original SysTracer screenshot
    const wchar_t* subKey;
};

static const WatchedRegKey kWatchedRegKeys[] = {
    { HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
    { HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
    { HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" },
    { HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer" },
    { HKEY_CURRENT_USER,  L"HKCU", L"Environment" },
    { HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" },
    { HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
    { HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" },
    { HKEY_LOCAL_MACHINE, L"HKLM", L"SYSTEM\\CurrentControlSet\\Services" }
};

static std::map<std::wstring, std::wstring> SnapshotKeyValues(HKEY hRoot, const wchar_t* subKey) {
    std::map<std::wstring, std::wstring> result;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(hRoot, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) return result;

    DWORD idx = 0;
    wchar_t valName[512];
    std::vector<BYTE> dataBuf(8192);
    for (;;) {
        DWORD cchName = 512;
        DWORD cbData = (DWORD)dataBuf.size();
        DWORD type = 0;
        LONG res = RegEnumValueW(hKey, idx++, valName, &cchName, nullptr, &type, dataBuf.data(), &cbData);
        if (res != ERROR_SUCCESS) break;

        std::wstring formatted;
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            formatted = std::wstring((const wchar_t*)dataBuf.data(), cbData / sizeof(wchar_t));
            while (!formatted.empty() && formatted.back() == L'\0') formatted.pop_back();
        } else if (type == REG_DWORD && cbData >= 4) {
            wchar_t dec[32];
            swprintf_s(dec, L"%lu", *(DWORD*)dataBuf.data());
            formatted = dec;
        } else {
            std::wostringstream hexStream;
            DWORD showBytes = std::min<DWORD>(cbData, 12);
            for (DWORD b = 0; b < showBytes; b++) {
                wchar_t hb[8];
                swprintf_s(hb, L"%02X ", dataBuf[b]);
                hexStream << hb;
            }
            if (cbData > showBytes) hexStream << L"...";
            formatted = hexStream.str();
        }
        result[valName] = formatted;
    }

    idx = 0;
    wchar_t subName[512];
    for (;;) {
        DWORD cchSub = 512;
        if (RegEnumKeyExW(hKey, idx++, subName, &cchSub, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        result[std::wstring(L"__SUBKEY__") + subName] = L"";
    }

    RegCloseKey(hKey);
    return result;
}

static void RegistryMonitorWorker() {
    std::map<std::wstring, std::map<std::wstring, std::wstring>> snapshots;
    for (const auto& wk : kWatchedRegKeys) {
        std::wstring fullKey = std::wstring(wk.shortRoot) + L"\\" + wk.subKey;
        snapshots[fullKey] = SnapshotKeyValues(wk.root, wk.subKey);
    }

    while (g_isTracing.load()) {
        for (const auto& wk : kWatchedRegKeys) {
            if (!g_isTracing.load()) break;
            std::wstring fullKey = std::wstring(wk.shortRoot) + L"\\" + wk.subKey;
            auto cur = SnapshotKeyValues(wk.root, wk.subKey);
            auto& prev = snapshots[fullKey];

            DWORD attrPid = GetDefaultActivePid();
            std::wstring pName, pPath;
            DWORD ppid = 0;
            GetTrackedProcessNameAndPath(attrPid, pName, pPath, ppid);

            for (const auto& kv : cur) {
                auto it = prev.find(kv.first);
                bool isSubkey = (kv.first.rfind(L"__SUBKEY__", 0) == 0);
                std::wstring itemKey = isSubkey ? (fullKey + L"\\" + kv.first.substr(10)) : fullKey;
                std::wstring valName = isSubkey ? L"" : kv.first;

                if (it == prev.end()) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_REGISTRY, OP_ADDED, itemKey, valName, kv.second,
                                       isSubkey ? L"create registry key" : L"set registry value");
                } else if (it->second != kv.second) {
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_REGISTRY, OP_MODIFIED, itemKey, valName, kv.second,
                                       L"set registry value");
                }
            }
            for (const auto& kv : prev) {
                if (cur.find(kv.first) == cur.end()) {
                    bool isSubkey = (kv.first.rfind(L"__SUBKEY__", 0) == 0);
                    std::wstring itemKey = isSubkey ? (fullKey + L"\\" + kv.first.substr(10)) : fullKey;
                    std::wstring valName = isSubkey ? L"" : kv.first;
                    DispatchTraceEvent(attrPid, ppid, pName, pPath, CAT_REGISTRY, OP_DELETED, itemKey, valName, kv.second,
                                       isSubkey ? L"delete registry key" : L"delete registry value");
                }
            }
            prev.swap(cur);
        }
        Sleep(300);
    }
}

// 4. Real-Time Network Monitor Worker
static void NetworkMonitorWorker() {
    std::set<std::wstring> seenConnections;
    bool firstPass = true;

    while (g_isTracing.load()) {
        ULONG sz = 0;
        GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (sz > 0) {
            std::vector<BYTE> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                auto* tbl = (MIB_TCPTABLE_OWNER_PID*)buf.data();
                for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
                    const auto& row = tbl->table[i];
                    DWORD pid = row.dwOwningPid;
                    if (pid == 0) continue;

                    std::wstring pName, pPath;
                    DWORD ppid = 0;
                    GetTrackedProcessNameAndPath(pid, pName, pPath, ppid);
                    if (!IsPidTraced(pid, ppid)) continue;

                    IN_ADDR localAddr{}, remoteAddr{};
                    localAddr.S_un.S_addr = (ULONG)row.dwLocalAddr;
                    remoteAddr.S_un.S_addr = (ULONG)row.dwRemoteAddr;
                    USHORT localPort = ntohs((USHORT)row.dwLocalPort);
                    USHORT remotePort = ntohs((USHORT)row.dwRemotePort);

                    wchar_t connDesc[256];
                    char lStr[32] = {}, rStr[32] = {};
                    inet_ntop(AF_INET, &localAddr, lStr, sizeof(lStr));
                    inet_ntop(AF_INET, &remoteAddr, rStr, sizeof(rStr));

                    const wchar_t* proto = (remotePort == 80 || remotePort == 443 || remotePort == 8080) ? L"http" :
                                           (remotePort == 53) ? L"dns" :
                                           (remotePort == 25 || remotePort == 587) ? L"smtp" : L"unknown";

                    swprintf_s(connDesc, L"src: %S:%u dst: %S:%u", lStr, localPort, rStr, remotePort);
                    if (seenConnections.insert(connDesc).second && !firstPass) {
                        DispatchTraceEvent(pid, ppid, pName, pPath, CAT_NETWORK, OP_ADDED, connDesc, L"", L"", proto);
                    }
                }
            }
        }
        firstPass = false;
        Sleep(400);
    }
}

// ============================================================================
// Category TreeView & StatusBar Updating Functions
// ============================================================================

static HTREEITEM InsertCategoryNode(HTREEITEM hParent, const wchar_t* text, int iconIdx, const TreeFilterNode& flt) {
    TVINSERTSTRUCTW tvis{};
    tvis.hParent = hParent;
    tvis.hInsertAfter = TVI_LAST;
    tvis.item.mask = TVIF_TEXT | TVIF_IMAGE | TVIF_SELECTEDIMAGE;
    tvis.item.pszText = (LPWSTR)text;
    tvis.item.iImage = iconIdx;
    tvis.item.iSelectedImage = iconIdx;
    HTREEITEM hItem = TreeView_InsertItem(g_hTreeCat, &tvis);
    if (hItem) {
        g_treeFilters[hItem] = flt;
    }
    return hItem;
}

static void SetTreeItemText(HTREEITEM hItem, const wchar_t* fmt, uint32_t count) {
    if (!g_hTreeCat || !hItem) return;
    wchar_t buf[128];
    swprintf_s(buf, fmt, count);
    TVITEMW tvi{};
    tvi.mask = TVIF_HANDLE | TVIF_TEXT;
    tvi.hItem = hItem;
    tvi.pszText = buf;
    TreeView_SetItem(g_hTreeCat, &tvi);
}

static void InitCategoryTreeStructure() {
    if (!g_hTreeCat) return;
    SendMessageW(g_hTreeCat, WM_SETREDRAW, FALSE, 0);
    TreeView_DeleteAllItems(g_hTreeCat);
    g_treeFilters.clear();
    g_pathTreeItems.clear();

    memset(g_catCount, 0, sizeof(g_catCount));
    memset(g_catOpCount, 0, sizeof(g_catOpCount));
    g_threatCount = 0;

    g_hItemSystem = InsertCategoryNode(TVI_ROOT, L"System", ICO_SYSTEM, { TreeFilterNode::FLT_ALL_SYSTEM, CAT_FILE, OP_ADDED, L"" });

    // File(0) -> Added(0), Modified(0), Deleted(0), Renamed(0)
    g_hItemFile = InsertCategoryNode(g_hItemSystem, L"File(0)", ICO_FILE, { TreeFilterNode::FLT_CATEGORY, CAT_FILE, OP_ADDED, L"" });
    g_hItemFileOp[OP_ADDED]    = InsertCategoryNode(g_hItemFile, L"Added(0)",    ICO_ADDED,    { TreeFilterNode::FLT_CAT_OP, CAT_FILE, OP_ADDED, L"" });
    g_hItemFileOp[OP_MODIFIED] = InsertCategoryNode(g_hItemFile, L"Modified(0)", ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_FILE, OP_MODIFIED, L"" });
    g_hItemFileOp[OP_DELETED]  = InsertCategoryNode(g_hItemFile, L"Deleted(0)",  ICO_DELETED,  { TreeFilterNode::FLT_CAT_OP, CAT_FILE, OP_DELETED, L"" });
    g_hItemFileOp[OP_RENAMED]  = InsertCategoryNode(g_hItemFile, L"Renamed(0)",  ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_FILE, OP_RENAMED, L"" });

    // Registry(0) -> Added(0), Modified(0), Deleted(0), Renamed(0)
    g_hItemReg = InsertCategoryNode(g_hItemSystem, L"Registry(0)", ICO_REGISTRY, { TreeFilterNode::FLT_CATEGORY, CAT_REGISTRY, OP_ADDED, L"" });
    g_hItemRegOp[OP_ADDED]    = InsertCategoryNode(g_hItemReg, L"Added(0)",    ICO_ADDED,    { TreeFilterNode::FLT_CAT_OP, CAT_REGISTRY, OP_ADDED, L"" });
    g_hItemRegOp[OP_MODIFIED] = InsertCategoryNode(g_hItemReg, L"Modified(0)", ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_REGISTRY, OP_MODIFIED, L"" });
    g_hItemRegOp[OP_DELETED]  = InsertCategoryNode(g_hItemReg, L"Deleted(0)",  ICO_DELETED,  { TreeFilterNode::FLT_CAT_OP, CAT_REGISTRY, OP_DELETED, L"" });
    g_hItemRegOp[OP_RENAMED]  = InsertCategoryNode(g_hItemReg, L"Renamed(0)",  ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_REGISTRY, OP_RENAMED, L"" });

    // Memory(0) -> Process(0), Driver(0), Hook(0)
    g_hItemMem = InsertCategoryNode(g_hItemSystem, L"Memory(0)", ICO_MEMORY, { TreeFilterNode::FLT_MEMORY_GROUP, CAT_MEMORY, OP_ADDED, L"" });

    g_hItemProc = InsertCategoryNode(g_hItemMem, L"Process(0)", ICO_PROCESS, { TreeFilterNode::FLT_CATEGORY, CAT_PROCESS, OP_ADDED, L"" });
    g_hItemProcOp[0] = InsertCategoryNode(g_hItemProc, L"Added(0)",    ICO_ADDED,    { TreeFilterNode::FLT_CAT_OP, CAT_PROCESS, OP_ADDED, L"" });
    g_hItemProcOp[1] = InsertCategoryNode(g_hItemProc, L"Modified(0)", ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_PROCESS, OP_MODIFIED, L"" });
    g_hItemProcOp[2] = InsertCategoryNode(g_hItemProc, L"Deleted(0)",  ICO_DELETED,  { TreeFilterNode::FLT_CAT_OP, CAT_PROCESS, OP_DELETED, L"" });

    g_hItemDrv = InsertCategoryNode(g_hItemMem, L"Driver(0)", ICO_DRIVER, { TreeFilterNode::FLT_CATEGORY, CAT_DRIVER, OP_ADDED, L"" });
    g_hItemDrvOp[0] = InsertCategoryNode(g_hItemDrv, L"Added(0)",    ICO_ADDED,    { TreeFilterNode::FLT_CAT_OP, CAT_DRIVER, OP_ADDED, L"" });
    g_hItemDrvOp[1] = InsertCategoryNode(g_hItemDrv, L"Modified(0)", ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_DRIVER, OP_MODIFIED, L"" });
    g_hItemDrvOp[2] = InsertCategoryNode(g_hItemDrv, L"Deleted(0)",  ICO_DELETED,  { TreeFilterNode::FLT_CAT_OP, CAT_DRIVER, OP_DELETED, L"" });

    g_hItemHook = InsertCategoryNode(g_hItemMem, L"Hook(0)", ICO_HOOK, { TreeFilterNode::FLT_CATEGORY, CAT_HOOK, OP_ADDED, L"" });
    g_hItemHookOp[0] = InsertCategoryNode(g_hItemHook, L"Added(0)",    ICO_ADDED,    { TreeFilterNode::FLT_CAT_OP, CAT_HOOK, OP_ADDED, L"" });
    g_hItemHookOp[1] = InsertCategoryNode(g_hItemHook, L"Modified(0)", ICO_MODIFIED, { TreeFilterNode::FLT_CAT_OP, CAT_HOOK, OP_MODIFIED, L"" });
    g_hItemHookOp[2] = InsertCategoryNode(g_hItemHook, L"Deleted(0)",  ICO_DELETED,  { TreeFilterNode::FLT_CAT_OP, CAT_HOOK, OP_DELETED, L"" });

    // Network(0) & Threat(0)
    g_hItemNet    = InsertCategoryNode(g_hItemSystem, L"Network(0)", ICO_NETWORK, { TreeFilterNode::FLT_CATEGORY, CAT_NETWORK, OP_ADDED, L"" });
    g_hItemThreat = InsertCategoryNode(g_hItemSystem, L"Threat(0)",  ICO_THREAT,  { TreeFilterNode::FLT_THREAT_ONLY, CAT_FILE, OP_ADDED, L"" });

    // Expand tree nodes like the screenshot
    TreeView_Expand(g_hTreeCat, g_hItemSystem, TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemFile,   TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemReg,    TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemMem,    TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemProc,   TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemDrv,    TVE_EXPAND);
    TreeView_Expand(g_hTreeCat, g_hItemHook,   TVE_EXPAND);

    SendMessageW(g_hTreeCat, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_hTreeCat, nullptr, TRUE);
}

// Dynamically inserts directory/key path hierarchy nodes under File/Registry Op nodes
static void UpdateCategoryTreeForEvent(const TraceEvent& ev) {
    g_catCount[ev.category]++;
    g_catOpCount[ev.category][ev.op]++;
    if (ev.level == LEVEL_THREAT || ev.level == LEVEL_WARNING) {
        g_threatCount++;
        SetTreeItemText(g_hItemThreat, L"Threat(%u)", g_threatCount);
    }

    if (ev.category == CAT_FILE) {
        SetTreeItemText(g_hItemFile, L"File(%u)", g_catCount[CAT_FILE]);
        const wchar_t* opFmt = (ev.op == OP_ADDED) ? L"Added(%u)" :
                               (ev.op == OP_MODIFIED) ? L"Modified(%u)" :
                               (ev.op == OP_DELETED) ? L"Deleted(%u)" : L"Renamed(%u)";
        SetTreeItemText(g_hItemFileOp[ev.op], opFmt, g_catOpCount[CAT_FILE][ev.op]);

        // Extract parent directory segments (up to 3 levels deep so tree stays fast & clean like screenshot)
        std::wstring dirPath = ev.targetPath;
        size_t lastSlash = dirPath.find_last_of(L'\\');
        if (lastSlash != std::wstring::npos) {
            dirPath = dirPath.substr(0, lastSlash);
        }
        std::wstringstream ss(dirPath);
        std::wstring seg, accum;
        HTREEITEM hCurParent = g_hItemFileOp[ev.op];
        int depth = 0;
        while (std::getline(ss, seg, L'\\') && depth < 3) {
            if (seg.empty()) continue;
            if (!accum.empty()) accum += L"\\";
            accum += seg;
            std::wstring mapKey = L"F:" + std::to_wstring((int)ev.op) + L":" + accum;
            auto it = g_pathTreeItems.find(mapKey);
            if (it == g_pathTreeItems.end()) {
                HTREEITEM hNew = InsertCategoryNode(hCurParent, seg.c_str(), ICO_FOLDER,
                    { TreeFilterNode::FLT_CAT_OP_PATH, CAT_FILE, ev.op, accum });
                g_pathTreeItems[mapKey] = hNew;
                if (depth == 0) TreeView_Expand(g_hTreeCat, hCurParent, TVE_EXPAND);
                hCurParent = hNew;
            } else {
                hCurParent = it->second;
            }
            depth++;
        }
    } else if (ev.category == CAT_REGISTRY) {
        SetTreeItemText(g_hItemReg, L"Registry(%u)", g_catCount[CAT_REGISTRY]);
        const wchar_t* opFmt = (ev.op == OP_ADDED) ? L"Added(%u)" :
                               (ev.op == OP_MODIFIED) ? L"Modified(%u)" :
                               (ev.op == OP_DELETED) ? L"Deleted(%u)" : L"Renamed(%u)";
        SetTreeItemText(g_hItemRegOp[ev.op], opFmt, g_catOpCount[CAT_REGISTRY][ev.op]);

        std::wstringstream ss(ev.targetPath);
        std::wstring seg, accum;
        HTREEITEM hCurParent = g_hItemRegOp[ev.op];
        int depth = 0;
        while (std::getline(ss, seg, L'\\') && depth < 2) {
            if (seg.empty()) continue;
            if (!accum.empty()) accum += L"\\";
            accum += seg;
            std::wstring mapKey = L"R:" + std::to_wstring((int)ev.op) + L":" + accum;
            auto it = g_pathTreeItems.find(mapKey);
            if (it == g_pathTreeItems.end()) {
                HTREEITEM hNew = InsertCategoryNode(hCurParent, seg.c_str(), ICO_FOLDER,
                    { TreeFilterNode::FLT_CAT_OP_PATH, CAT_REGISTRY, ev.op, accum });
                g_pathTreeItems[mapKey] = hNew;
                if (depth == 0) TreeView_Expand(g_hTreeCat, hCurParent, TVE_EXPAND);
                hCurParent = hNew;
            } else {
                hCurParent = it->second;
            }
            depth++;
        }
    } else if (ev.category == CAT_PROCESS || ev.category == CAT_DRIVER || ev.category == CAT_HOOK || ev.category == CAT_MEMORY) {
        uint32_t memTotal = g_catCount[CAT_PROCESS] + g_catCount[CAT_DRIVER] + g_catCount[CAT_HOOK] + g_catCount[CAT_MEMORY];
        SetTreeItemText(g_hItemMem, L"Memory(%u)", memTotal);

        if (ev.category == CAT_PROCESS) {
            SetTreeItemText(g_hItemProc, L"Process(%u)", g_catCount[CAT_PROCESS]);
            SetTreeItemText(g_hItemProcOp[0], L"Added(%u)",    g_catOpCount[CAT_PROCESS][OP_ADDED]);
            SetTreeItemText(g_hItemProcOp[1], L"Modified(%u)", g_catOpCount[CAT_PROCESS][OP_MODIFIED]);
            SetTreeItemText(g_hItemProcOp[2], L"Deleted(%u)",  g_catOpCount[CAT_PROCESS][OP_DELETED]);
        } else if (ev.category == CAT_DRIVER) {
            SetTreeItemText(g_hItemDrv, L"Driver(%u)", g_catCount[CAT_DRIVER]);
            SetTreeItemText(g_hItemDrvOp[0], L"Added(%u)",    g_catOpCount[CAT_DRIVER][OP_ADDED]);
            SetTreeItemText(g_hItemDrvOp[1], L"Modified(%u)", g_catOpCount[CAT_DRIVER][OP_MODIFIED]);
            SetTreeItemText(g_hItemDrvOp[2], L"Deleted(%u)",  g_catOpCount[CAT_DRIVER][OP_DELETED]);
        } else if (ev.category == CAT_HOOK) {
            SetTreeItemText(g_hItemHook, L"Hook(%u)", g_catCount[CAT_HOOK]);
            SetTreeItemText(g_hItemHookOp[0], L"Added(%u)",    g_catOpCount[CAT_HOOK][OP_ADDED]);
            SetTreeItemText(g_hItemHookOp[1], L"Modified(%u)", g_catOpCount[CAT_HOOK][OP_MODIFIED]);
            SetTreeItemText(g_hItemHookOp[2], L"Deleted(%u)",  g_catOpCount[CAT_HOOK][OP_DELETED]);
        }
    } else if (ev.category == CAT_NETWORK) {
        SetTreeItemText(g_hItemNet, L"Network(%u)", g_catCount[CAT_NETWORK]);
    }
}

static void UpdateStatusBarCounts() {
    if (!g_hStatusBar) return;
    // Exact format from fcn.0046b190 and screenshot:
    // "File log: 50, Process log: 15, Registry log: 123, Network log: 0, Threat log: 0"
    wchar_t buf[256];
    swprintf_s(buf, L"File log: %u, Process log: %u, Registry log: %u, Network log: %u, Threat log: %u",
        g_catCount[CAT_FILE],
        g_catCount[CAT_PROCESS] + g_catCount[CAT_DRIVER] + g_catCount[CAT_HOOK] + g_catCount[CAT_MEMORY],
        g_catCount[CAT_REGISTRY],
        g_catCount[CAT_NETWORK],
        g_threatCount);
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 1, (LPARAM)buf);
}

static void UpdateOutputPaneContent() {
    if (!g_hOutEdit) return;
    if (g_outputTab == 1) {
        // Debug tab
        std::wostringstream ss;
        std::lock_guard<std::mutex> lk(g_dataMutex);
        for (const auto& line : g_debugLogLines) {
            ss << line << L"\r\n";
        }
        SetWindowTextW(g_hOutEdit, ss.str().c_str());
        return;
    }

    // Details tab: show selected ListView event details (using STR 62201..62264 labels)
    int sel = g_hListEvents ? ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED) : -1;
    if (sel < 0) {
        SetWindowTextW(g_hOutEdit, L"");
        return;
    }

    TraceEvent ev;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(g_dataMutex);
        if (sel < (int)g_visibleEventIndices.size()) {
            ev = g_allEvents[g_visibleEventIndices[sel]];
            found = true;
        }
    }
    if (!found) return;

    std::wostringstream ss;
    ss << L"Time: " << ev.timestampFull << L"\r\n";
    ss << L"pid/tid: " << ev.pid << L" (Parent PID: " << ev.ppid << L")\r\n";
    ss << L"process path: " << ev.procPath << L"\r\n";
    ss << L"Operation: " << ev.operationStr << L"\r\n";

    if (ev.category == CAT_FILE) {
        if (ev.op == OP_RENAMED) {
            ss << L"old path: " << ev.extraValue << L"\r\n";
            ss << L"new path: " << ev.targetPath << L"\r\n";
        } else {
            ss << L"file: " << ev.targetPath << L"\r\n";
        }
        ss << L"file size: " << ev.fileSize << L" bytes\r\n";
        ss << L"file md5: " << ev.fileMd5 << L"\r\n";
        if (!ev.backupPath.empty()) {
            ss << L"backup path: " << ev.backupPath << L"\r\n";
        }
    } else if (ev.category == CAT_REGISTRY) {
        ss << L"key: " << ev.targetPath << L"\r\n";
        if (!ev.extraValue.empty()) ss << L"value: " << ev.extraValue << L"\r\n";
        if (!ev.extraData.empty())  ss << L"data: " << ev.extraData << L"\r\n";
    } else {
        ss << L"info: " << (ev.infoStr.empty() ? ev.targetPath : ev.infoStr) << L"\r\n";
    }

    SetWindowTextW(g_hOutEdit, ss.str().c_str());
}

// ============================================================================
// Start / Stop Tracing Session Controller (TracerControl.cpp)
// ============================================================================

static void StopTracingSession() {
    if (!g_isTracing.exchange(false)) return;
    for (auto& th : g_workerThreads) {
        if (th.joinable()) th.join();
    }
    g_workerThreads.clear();
    GenerateHtmlReport();
    AddDebugLog(L"Tracing session stopped. HTML report generated in: " + g_sessionLogDir);

    if (g_hToolbar) {
        SendMessageW(g_hToolbar, TB_ENABLEBUTTON, ID_TRACER_START, MAKELONG(TRUE, 0));
        SendMessageW(g_hToolbar, TB_ENABLEBUTTON, ID_TRACER_STOP,  MAKELONG(FALSE, 0));
    }
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)L"Ready");
    }
}

static void StartTracingSession(TraceMode mode, DWORD targetPid, const std::wstring& newExePath, const std::wstring& newExeArgs) {
    StopTracingSession();

    {
        std::lock_guard<std::mutex> lk(g_dataMutex);
        g_allEvents.clear();
        g_visibleEventIndices.clear();
        g_tracedPids.clear();
        g_debugLogLines.clear();
    }
    if (g_hListEvents) ListView_DeleteAllItems(g_hListEvents);
    InitCategoryTreeStructure();
    UpdateStatusBarCounts();

    g_traceMode = mode;
    g_startTick = GetTickCount();
    std::wstring sTime;
    GetFormattedTimestamps(sTime, g_startTimeStr);

    std::wstring tag = L"AllProcs";
    if (mode == MODE_EXISTING_PROCESS) {
        tag = L"PID_" + std::to_wstring(targetPid);
        g_tracedPids.insert(targetPid);
        g_traceTargetDesc = L"PID " + std::to_wstring(targetPid);
    } else if (mode == MODE_NEW_PROCESS) {
        const wchar_t* fn = PathFindFileNameW(newExePath.c_str());
        tag = (fn && *fn) ? fn : L"NewProc";
        g_traceTargetDesc = newExePath + (newExeArgs.empty() ? L"" : (L" " + newExeArgs));
    } else {
        g_traceTargetDesc = L"Global (All Running Processes)";
    }

    CreateDirectoryW(g_settings.basedir.c_str(), nullptr);
    g_sessionLogDir = g_settings.basedir + L"\\" + GetFilenameTimestamp() + L"_" + tag;
    CreateDirectoryW(g_sessionLogDir.c_str(), nullptr);

    AddDebugLog(L"Starting 64-Bit Tracer Session (" + g_traceTargetDesc + L")");
    AddDebugLog(L"Session Log Directory: " + g_sessionLogDir);

    DWORD spawnedPid = 0;
    if (mode == MODE_NEW_PROCESS && !newExePath.empty()) {
        std::wstring cmdLine = L"\"" + newExePath + L"\"";
        if (!newExeArgs.empty()) cmdLine += L" " + newExeArgs;
        std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
        cmdBuf.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(newExePath.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                           CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
            spawnedPid = pi.dwProcessId;
            ProcessRecord rec;
            rec.pid = spawnedPid;
            rec.ppid = GetCurrentProcessId();
            const wchar_t* fn = PathFindFileNameW(newExePath.c_str());
            rec.name = (fn && *fn) ? fn : newExePath;
            rec.fullPath = newExePath;
            rec.commandLine = cmdLine;
            BOOL bWow = FALSE;
            if (IsWow64Process(pi.hProcess, &bWow)) rec.isWow64 = (bWow != FALSE);
            ComputeFileMd5AndSize(newExePath, rec.fileSize, rec.md5);
            {
                std::lock_guard<std::mutex> lk(g_dataMutex);
                g_tracedPids.insert(spawnedPid);
                g_processes[spawnedPid] = rec;
            }
            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            if (g_hMainWnd) {
                MessageBoxW(g_hMainWnd, (L"Failed to create target process:\n" + newExePath).c_str(),
                            L"SysTracer", MB_ICONERROR);
            }
            return;
        }
    }

    g_isTracing.store(true);

    if (g_hToolbar) {
        SendMessageW(g_hToolbar, TB_ENABLEBUTTON, ID_TRACER_START, MAKELONG(FALSE, 0));
        SendMessageW(g_hToolbar, TB_ENABLEBUTTON, ID_TRACER_STOP,  MAKELONG(TRUE, 0));
    }

    if (spawnedPid != 0) {
        DispatchTraceEvent(spawnedPid, GetCurrentProcessId(), PathFindFileNameW(newExePath.c_str()), newExePath,
            CAT_PROCESS, OP_ADDED, newExePath, L"", newExeArgs.empty() ? newExePath : (newExePath + L" " + newExeArgs));
    }

    g_workerThreads.emplace_back(ProcessAndSystemMonitorWorker);
    g_workerThreads.emplace_back(RegistryMonitorWorker);
    g_workerThreads.emplace_back(NetworkMonitorWorker);

    wchar_t userProfile[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH)) {
        g_workerThreads.emplace_back(FileDirectoryWatchWorker, std::wstring(userProfile));
    }
    wchar_t sysRoot[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"SystemRoot", sysRoot, MAX_PATH)) {
        g_workerThreads.emplace_back(FileDirectoryWatchWorker, std::wstring(sysRoot) + L"\\System32");
        g_workerThreads.emplace_back(FileDirectoryWatchWorker, std::wstring(sysRoot) + L"\\Prefetch");
        g_workerThreads.emplace_back(FileDirectoryWatchWorker, std::wstring(sysRoot) + L"\\Temp");
    }

    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)L"Ready");
    }
}

// ============================================================================
// 64-Bit Jump-To Implementation (Explorer /select & 64-bit RegEdit Jump-To!)
// ============================================================================

static std::wstring ExpandShortRegRoot(const std::wstring& keyPath) {
    if (keyPath.rfind(L"HKCU\\", 0) == 0) return L"HKEY_CURRENT_USER\\" + keyPath.substr(5);
    if (keyPath.rfind(L"HKLM\\", 0) == 0) return L"HKEY_LOCAL_MACHINE\\" + keyPath.substr(5);
    if (keyPath.rfind(L"HKU\\",  0) == 0) return L"HKEY_USERS\\" + keyPath.substr(4);
    if (keyPath.rfind(L"HKCR\\", 0) == 0) return L"HKEY_CLASSES_ROOT\\" + keyPath.substr(5);
    return keyPath;
}

static void NavigateRegEditTree64(const std::wstring& fullKeyPath) {
    HWND hRegEdit = FindWindowW(L"RegEdit_RegEdit", nullptr);
    if (!hRegEdit) return;
    HWND hTree = FindWindowExW(hRegEdit, nullptr, L"SysTreeView32", nullptr);
    if (!hTree) return;

    DWORD regPid = 0;
    GetWindowThreadProcessId(hTree, &regPid);
    if (!regPid) return;

    HANDLE hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, regPid);
    if (!hProc) return;

    void* remoteItem = VirtualAllocEx(hProc, nullptr, sizeof(TVITEMW), MEM_COMMIT, PAGE_READWRITE);
    void* remoteText = VirtualAllocEx(hProc, nullptr, 512 * sizeof(wchar_t), MEM_COMMIT, PAGE_READWRITE);
    if (remoteItem && remoteText) {
        HTREEITEM hRoot = (HTREEITEM)SendMessageW(hTree, TVM_GETNEXTITEM, TVGN_ROOT, 0);
        if (hRoot) {
            SendMessageW(hTree, TVM_EXPAND, TVE_EXPAND, (LPARAM)hRoot);
            HTREEITEM hCurParent = hRoot;

            std::wstringstream ss(fullKeyPath);
            std::wstring segment;
            while (std::getline(ss, segment, L'\\')) {
                if (segment.empty()) continue;
                HTREEITEM hChild = (HTREEITEM)SendMessageW(hTree, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hCurParent);
                HTREEITEM hMatched = nullptr;
                while (hChild) {
                    TVITEMW tvi{};
                    tvi.mask = TVIF_TEXT | TVIF_HANDLE;
                    tvi.hItem = hChild;
                    tvi.pszText = (LPWSTR)remoteText;
                    tvi.cchTextMax = 511;
                    SIZE_T bw = 0;
                    WriteProcessMemory(hProc, remoteItem, &tvi, sizeof(tvi), &bw);
                    if (SendMessageW(hTree, TVM_GETITEMW, 0, (LPARAM)remoteItem)) {
                        wchar_t localBuf[512] = {};
                        ReadProcessMemory(hProc, remoteText, localBuf, sizeof(localBuf) - sizeof(wchar_t), &bw);
                        if (_wcsicmp(localBuf, segment.c_str()) == 0) {
                            hMatched = hChild;
                            break;
                        }
                    }
                    hChild = (HTREEITEM)SendMessageW(hTree, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)hChild);
                }
                if (!hMatched) break;
                SendMessageW(hTree, TVM_EXPAND, TVE_EXPAND, (LPARAM)hMatched);
                SendMessageW(hTree, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hMatched);
                hCurParent = hMatched;
            }
        }
    }
    if (remoteItem) VirtualFreeEx(hProc, remoteItem, 0, MEM_RELEASE);
    if (remoteText) VirtualFreeEx(hProc, remoteText, 0, MEM_RELEASE);
    CloseHandle(hProc);
}

static void JumpToEventTarget(const TraceEvent& ev) {
    PVOID oldWow64 = nullptr;
    Wow64DisableWow64FsRedirection(&oldWow64);

    if (ev.category == CAT_FILE || ev.category == CAT_PROCESS || ev.category == CAT_MEMORY) {
        std::wstring path = (ev.category == CAT_FILE) ? ev.targetPath : ev.procPath;
        if (!path.empty()) {
            std::wstring param = L"/select,\"" + path + L"\"";
            ShellExecuteW(g_hMainWnd, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
        }
    } else if (ev.category == CAT_REGISTRY) {
        std::wstring expandedKey = ExpandShortRegRoot(ev.targetPath);
        HKEY hKey = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit",
                            0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
            std::wstring lastKey = L"Computer\\" + expandedKey;
            RegSetValueExW(hKey, L"LastKey", 0, REG_SZ, (const BYTE*)lastKey.c_str(), (DWORD)((lastKey.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        }
        if (FindWindowW(L"RegEdit_RegEdit", nullptr)) {
            NavigateRegEditTree64(expandedKey);
        } else {
            ShellExecuteW(g_hMainWnd, L"open", L"regedit.exe", L"-m", nullptr, SW_SHOWNORMAL);
        }
    }
}

static void ShowFilePropertiesDialog(const std::wstring& path) {
    if (path.empty()) return;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_INVOKEIDLIST;
    sei.hwnd = g_hMainWnd;
    sei.lpVerb = L"properties";
    sei.lpFile = path.c_str();
    sei.nShow = SW_SHOW;
    ShellExecuteExW(&sei);
}

// ============================================================================
// GUI Dialogs: Select Trace Target (CAttachDialog) & Settings (DialogSettings)
// ============================================================================

static WORD* AlignDword(WORD* p) {
    uintptr_t u = (uintptr_t)p;
    u = (u + 3) & ~uintptr_t(3);
    return (WORD*)u;
}

static WORD* WriteWStr(WORD* p, const wchar_t* s) {
    while ((*p++ = (WORD)*s++) != 0) {}
    return p;
}

static WORD* AddDlgControl(WORD* p, DWORD style, short x, short y, short cx, short cy, WORD id, WORD clsAtom, const wchar_t* text) {
    p = AlignDword(p);
    auto* item = (DLGITEMTEMPLATE*)p;
    item->style = WS_CHILD | WS_VISIBLE | style;
    item->dwExtendedStyle = 0;
    item->x = x; item->y = y; item->cx = cx; item->cy = cy;
    item->id = id;
    p = (WORD*)(item + 1);
    *p++ = 0xFFFF; *p++ = clsAtom;
    p = WriteWStr(p, text);
    *p++ = 0;
    return p;
}

static WORD* AddDlgControlClassName(WORD* p, DWORD style, DWORD exStyle, short x, short y, short cx, short cy, WORD id, const wchar_t* clsName, const wchar_t* text) {
    p = AlignDword(p);
    auto* item = (DLGITEMTEMPLATE*)p;
    item->style = WS_CHILD | WS_VISIBLE | style;
    item->dwExtendedStyle = exStyle;
    item->x = x; item->y = y; item->cx = cx; item->cy = cy;
    item->id = id;
    p = (WORD*)(item + 1);
    p = WriteWStr(p, clsName);
    p = WriteWStr(p, text);
    *p++ = 0;
    return p;
}

enum AttachDlgIds {
    IDD_RAD_ALL   = 301,
    IDD_RAD_EXIST = 302,
    IDD_RAD_NEW   = 303,
    IDD_LV_PROCS  = 304,
    IDD_BTN_REFR  = 305,
    IDD_EDT_EXE   = 306,
    IDD_BTN_BRW   = 307,
    IDD_EDT_ARGS  = 308
};

struct AttachDlgResult {
    bool accepted = false;
    TraceMode mode = MODE_ALL_PROCESSES;
    DWORD pid = 0;
    std::wstring exePath;
    std::wstring exeArgs;
};
static AttachDlgResult g_attachRes;

static void PopulateAttachProcessList(HWND hLv) {
    ListView_DeleteAllItems(hLv);
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int row = 0;
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == GetCurrentProcessId()) continue;
            std::wstring fullPath, cmdLine;
            bool isWow64 = false;
            GetProcessDetails64(pe.th32ProcessID, fullPath, cmdLine, isWow64);

            wchar_t pidStr[32];
            swprintf_s(pidStr, L"%lu", pe.th32ProcessID);

            LVITEMW lvi{};
            lvi.mask = LVIF_TEXT | LVIF_PARAM;
            lvi.iItem = row;
            lvi.pszText = pidStr;
            lvi.lParam = (LPARAM)pe.th32ProcessID;
            int idx = ListView_InsertItem(hLv, &lvi);

            ListView_SetItemText(hLv, idx, 1, pe.szExeFile);
            ListView_SetItemText(hLv, idx, 2, (LPWSTR)(isWow64 ? L"32-bit (WOW64)" : L"64-bit (x64)"));
            ListView_SetItemText(hLv, idx, 3, (LPWSTR)(fullPath.empty() ? pe.szExeFile : fullPath.c_str()));
            row++;
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
}

static INT_PTR CALLBACK AttachDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG: {
        CheckRadioButton(hDlg, IDD_RAD_ALL, IDD_RAD_NEW, IDD_RAD_ALL);
        HWND hLv = GetDlgItem(hDlg, IDD_LV_PROCS);
        ListView_SetExtendedListViewStyle(hLv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 55;  col.pszText = (LPWSTR)L"PID";          ListView_InsertColumn(hLv, 0, &col);
        col.cx = 125; col.pszText = (LPWSTR)L"Process Name"; ListView_InsertColumn(hLv, 1, &col);
        col.cx = 90;  col.pszText = (LPWSTR)L"Arch";         ListView_InsertColumn(hLv, 2, &col);
        col.cx = 260; col.pszText = (LPWSTR)L"Process Path"; ListView_InsertColumn(hLv, 3, &col);

        PopulateAttachProcessList(hLv);
        return TRUE;
    }
    case WM_COMMAND: {
        WORD id = LOWORD(wParam);
        if (id == IDD_BTN_REFR) {
            PopulateAttachProcessList(GetDlgItem(hDlg, IDD_LV_PROCS));
            return TRUE;
        }
        if (id == IDD_BTN_BRW) {
            wchar_t fileBuf[MAX_PATH] = {};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hDlg;
            ofn.lpstrFilter = L"Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            if (GetOpenFileNameW(&ofn)) {
                SetDlgItemTextW(hDlg, IDD_EDT_EXE, fileBuf);
                CheckRadioButton(hDlg, IDD_RAD_ALL, IDD_RAD_NEW, IDD_RAD_NEW);
            }
            return TRUE;
        }
        if (id == IDOK) {
            if (IsDlgButtonChecked(hDlg, IDD_RAD_ALL) == BST_CHECKED) {
                g_attachRes.mode = MODE_ALL_PROCESSES;
                g_attachRes.accepted = true;
                EndDialog(hDlg, IDOK);
            } else if (IsDlgButtonChecked(hDlg, IDD_RAD_EXIST) == BST_CHECKED) {
                HWND hLv = GetDlgItem(hDlg, IDD_LV_PROCS);
                int sel = ListView_GetNextItem(hLv, -1, LVNI_SELECTED);
                if (sel < 0) {
                    MessageBoxW(hDlg, L"Please select a running process from the list.", L"Select Trace Target", MB_ICONWARNING);
                    return TRUE;
                }
                LVITEMW lvi{};
                lvi.mask = LVIF_PARAM;
                lvi.iItem = sel;
                ListView_GetItem(hLv, &lvi);
                g_attachRes.mode = MODE_EXISTING_PROCESS;
                g_attachRes.pid = (DWORD)lvi.lParam;
                g_attachRes.accepted = true;
                EndDialog(hDlg, IDOK);
            } else {
                wchar_t exeBuf[MAX_PATH] = {}, argsBuf[512] = {};
                GetDlgItemTextW(hDlg, IDD_EDT_EXE, exeBuf, MAX_PATH);
                GetDlgItemTextW(hDlg, IDD_EDT_ARGS, argsBuf, 512);
                if (wcslen(exeBuf) == 0) {
                    MessageBoxW(hDlg, L"Please specify an executable file to create and trace.", L"Select Trace Target", MB_ICONWARNING);
                    return TRUE;
                }
                g_attachRes.mode = MODE_NEW_PROCESS;
                g_attachRes.exePath = exeBuf;
                g_attachRes.exeArgs = argsBuf;
                g_attachRes.accepted = true;
                EndDialog(hDlg, IDOK);
            }
            return TRUE;
        }
        if (id == IDCANCEL) {
            g_attachRes.accepted = false;
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lParam;
        if (nm->idFrom == IDD_LV_PROCS && (nm->code == NM_CLICK || nm->code == NM_DBLCLK)) {
            CheckRadioButton(hDlg, IDD_RAD_ALL, IDD_RAD_NEW, IDD_RAD_EXIST);
            if (nm->code == NM_DBLCLK) SendMessageW(hDlg, WM_COMMAND, IDOK, 0);
        }
        break;
    }
    }
    return FALSE;
}

static bool ShowAttachTargetDialog(HWND hParent) {
    g_attachRes = {};
    std::vector<BYTE> buf(8192, 0);
    auto* dlg = (DLGTEMPLATE*)buf.data();
    dlg->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_CENTER | DS_SETFONT;
    dlg->cdit = 12;
    dlg->x = 0; dlg->y = 0; dlg->cx = 360; dlg->cy = 255;

    WORD* p = (WORD*)(dlg + 1);
    *p++ = 0; *p++ = 0;
    p = WriteWStr(p, L"Select Trace Target");
    *p++ = 8;
    p = WriteWStr(p, L"Tahoma");

    p = AddDlgControl(p, BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, 10, 10, 260, 12, IDD_RAD_ALL, 0x0080, L"Trace all running processes");
    p = AddDlgControl(p, BS_AUTORADIOBUTTON | WS_TABSTOP, 10, 26, 200, 12, IDD_RAD_EXIST, 0x0080, L"Trace an existing process:");
    p = AddDlgControl(p, BS_PUSHBUTTON | WS_TABSTOP, 295, 24, 55, 14, IDD_BTN_REFR, 0x0080, L"Refresh");
    p = AddDlgControlClassName(p, LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP, 0,
                               18, 42, 332, 110, IDD_LV_PROCS, WC_LISTVIEWW, L"");

    p = AddDlgControl(p, BS_AUTORADIOBUTTON | WS_TABSTOP, 10, 158, 220, 12, IDD_RAD_NEW, 0x0080, L"Create and trace a new process:");
    p = AddDlgControl(p, SS_LEFT, 20, 175, 55, 10, 0xFFFF, 0x0082, L"Executable:");
    p = AddDlgControl(p, ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 78, 173, 212, 13, IDD_EDT_EXE, 0x0081, L"");
    p = AddDlgControl(p, BS_PUSHBUTTON | WS_TABSTOP, 295, 172, 55, 14, IDD_BTN_BRW, 0x0080, L"Browse...");
    p = AddDlgControl(p, SS_LEFT, 20, 193, 55, 10, 0xFFFF, 0x0082, L"Command Line:");
    p = AddDlgControl(p, ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 78, 191, 272, 13, IDD_EDT_ARGS, 0x0081, L"");

    p = AddDlgControl(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 230, 232, 55, 15, IDOK, 0x0080, L"OK");
    p = AddDlgControl(p, BS_PUSHBUTTON | WS_TABSTOP, 295, 232, 55, 15, IDCANCEL, 0x0080, L"Cancel");

    DialogBoxIndirectParamW(g_hInst, dlg, hParent, AttachDlgProc, 0);
    return g_attachRes.accepted;
}

enum SettingsDlgIds {
    IDD_SET_LOGDIR   = 401,
    IDD_SET_BROWSE   = 402,
    IDD_SET_BACKUP   = 403,
    IDD_SET_ORIGBKP  = 404,
    IDD_SET_TEXTLOG  = 405,
    IDD_SET_GENSIG   = 406,
    IDD_SET_CAPTURE  = 407,
    IDD_SET_DBGLOG   = 408,
    IDD_SET_POPTRAY  = 409,
    IDD_SET_AUTOSTOP = 410
};

static INT_PTR CALLBACK SettingsDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG:
        SetDlgItemTextW(hDlg, IDD_SET_LOGDIR, g_settings.basedir.c_str());
        CheckDlgButton(hDlg, IDD_SET_BACKUP,   g_settings.backupfile   ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_ORIGBKP,  g_settings.originbackup ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_TEXTLOG,  g_settings.textlog      ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_GENSIG,   g_settings.gensig       ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_CAPTURE,  g_settings.capture      ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_DBGLOG,   g_settings.debuglog     ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_POPTRAY,  g_settings.poptray      ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hDlg, IDD_SET_AUTOSTOP, g_settings.autostop     ? BST_CHECKED : BST_UNCHECKED);
        return TRUE;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDD_SET_BROWSE) {
            BROWSEINFOW bi{};
            bi.hwndOwner = hDlg;
            bi.lpszTitle = L"Select Log Directory:";
            bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
            if (pidl) {
                wchar_t path[MAX_PATH] = {};
                if (SHGetPathFromIDListW(pidl, path)) {
                    SetDlgItemTextW(hDlg, IDD_SET_LOGDIR, path);
                }
                CoTaskMemFree(pidl);
            }
            return TRUE;
        }
        if (LOWORD(wParam) == IDOK) {
            wchar_t dirBuf[MAX_PATH] = {};
            GetDlgItemTextW(hDlg, IDD_SET_LOGDIR, dirBuf, MAX_PATH);
            if (wcslen(dirBuf) > 0) g_settings.basedir = dirBuf;
            g_settings.backupfile   = IsDlgButtonChecked(hDlg, IDD_SET_BACKUP)   == BST_CHECKED;
            g_settings.originbackup = IsDlgButtonChecked(hDlg, IDD_SET_ORIGBKP)  == BST_CHECKED;
            g_settings.textlog      = IsDlgButtonChecked(hDlg, IDD_SET_TEXTLOG)  == BST_CHECKED;
            g_settings.gensig       = IsDlgButtonChecked(hDlg, IDD_SET_GENSIG)   == BST_CHECKED;
            g_settings.capture      = IsDlgButtonChecked(hDlg, IDD_SET_CAPTURE)  == BST_CHECKED;
            g_settings.debuglog     = IsDlgButtonChecked(hDlg, IDD_SET_DBGLOG)   == BST_CHECKED;
            g_settings.poptray      = IsDlgButtonChecked(hDlg, IDD_SET_POPTRAY)  == BST_CHECKED;
            g_settings.autostop     = IsDlgButtonChecked(hDlg, IDD_SET_AUTOSTOP) == BST_CHECKED;
            SaveSettings();
            EndDialog(hDlg, IDOK);
            return TRUE;
        }
        if (LOWORD(wParam) == IDCANCEL) {
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static void ShowSettingsDialog(HWND hParent) {
    std::vector<BYTE> buf(4096, 0);
    auto* dlg = (DLGTEMPLATE*)buf.data();
    dlg->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_CENTER | DS_SETFONT;
    dlg->cdit = 13;
    dlg->x = 0; dlg->y = 0; dlg->cx = 290; dlg->cy = 195;

    WORD* p = (WORD*)(dlg + 1);
    *p++ = 0; *p++ = 0;
    p = WriteWStr(p, L"Settings");
    *p++ = 8;
    p = WriteWStr(p, L"Tahoma");

    p = AddDlgControl(p, SS_LEFT, 10, 12, 55, 10, 0xFFFF, 0x0082, L"Log Directory:");
    p = AddDlgControl(p, ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 65, 10, 160, 13, IDD_SET_LOGDIR, 0x0081, L"");
    p = AddDlgControl(p, BS_PUSHBUTTON | WS_TABSTOP, 230, 9, 50, 14, IDD_SET_BROWSE, 0x0080, L"Browse...");

    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 32, 250, 12, IDD_SET_BACKUP,   0x0080, L"Backup modified files");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 47, 250, 12, IDD_SET_ORIGBKP,  0x0080, L"Keep same directory structure when backup");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 62, 250, 12, IDD_SET_TEXTLOG,  0x0080, L"Create behavior log");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 77, 250, 12, IDD_SET_GENSIG,   0x0080, L"Auto generate signatures");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 92, 250, 12, IDD_SET_CAPTURE,  0x0080, L"Auto take screenshots");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 107, 250, 12, IDD_SET_DBGLOG,  0x0080, L"Create debug log");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 122, 250, 12, IDD_SET_POPTRAY, 0x0080, L"Notify if dangerous behaviors detected");
    p = AddDlgControl(p, BS_AUTOCHECKBOX | WS_TABSTOP, 14, 137, 250, 12, IDD_SET_AUTOSTOP,0x0080, L"Stop tracing when target exits");

    p = AddDlgControl(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 170, 168, 50, 15, IDOK, 0x0080, L"OK");
    p = AddDlgControl(p, BS_PUSHBUTTON | WS_TABSTOP, 230, 168, 50, 15, IDCANCEL, 0x0080, L"Cancel");

    DialogBoxIndirectParamW(g_hInst, dlg, hParent, SettingsDlgProc, 0);
}

// ============================================================================
// Main Frame Window (Replicating Original Dockable Panes, Toolbar, and Layout)
// ============================================================================

static void RebuildVisibleEventList() {
    if (!g_hListEvents) return;
    SendMessageW(g_hListEvents, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_hListEvents);

    {
        std::lock_guard<std::mutex> lk(g_dataMutex);
        g_visibleEventIndices.clear();
        for (size_t i = 0; i < g_allEvents.size(); i++) {
            if (MatchesTreeFilter(g_allEvents[i], g_activeFilter)) {
                g_visibleEventIndices.push_back(i);
            }
        }
        ListView_SetItemCountEx(g_hListEvents, (int)g_visibleEventIndices.size(), LVSICF_NOINVALIDATEALL);
    }

    SendMessageW(g_hListEvents, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_hListEvents, nullptr, TRUE);
}

static void ExpandOrCollapseTreeRecursive(HTREEITEM hItem, UINT code) {
    while (hItem) {
        TreeView_Expand(g_hTreeCat, hItem, code);
        HTREEITEM hChild = TreeView_GetChild(g_hTreeCat, hItem);
        if (hChild) ExpandOrCollapseTreeRecursive(hChild, code);
        hItem = TreeView_GetNextSibling(g_hTreeCat, hItem);
    }
}

static void FindInListView(bool forward) {
    wchar_t query[256] = {};
    GetWindowTextW(g_hSearchEdit, query, 256);
    if (wcslen(query) == 0) return;

    std::wstring qLower = query;
    std::transform(qLower.begin(), qLower.end(), qLower.begin(), ::towlower);

    int startSel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
    std::lock_guard<std::mutex> lk(g_dataMutex);
    int n = (int)g_visibleEventIndices.size();
    if (n == 0) return;

    if (startSel < 0) startSel = forward ? -1 : n;

    for (int step = 1; step <= n; step++) {
        int idx = forward ? ((startSel + step) % n) : ((startSel - step + n * 2) % n);
        const auto& ev = g_allEvents[g_visibleEventIndices[idx]];
        std::wstring combined = ev.procPath + L" " + ev.operationStr + L" " + ev.infoStr;
        std::transform(combined.begin(), combined.end(), combined.begin(), ::towlower);
        if (combined.find(qLower) != std::wstring::npos) {
            ListView_SetItemState(g_hListEvents, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
            ListView_SetItemState(g_hListEvents, idx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            ListView_EnsureVisible(g_hListEvents, idx, FALSE);
            return;
        }
    }
    // STR 143 from original string table
    MessageBoxW(g_hMainWnd, L"Not found from the starting point.", L"SysTracer", MB_ICONINFORMATION);
}

static void LayoutMainWindow(HWND hWnd) {
    SendMessageW(g_hToolbar, TB_AUTOSIZE, 0, 0);
    if (g_showStatusBar) {
        ShowWindow(g_hStatusBar, SW_SHOW);
        SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
    } else {
        ShowWindow(g_hStatusBar, SW_HIDE);
    }

    RECT rcClient{}, rcStatus{}, rcTb{};
    GetClientRect(hWnd, &rcClient);
    GetWindowRect(g_hToolbar, &rcTb);
    int tbH = (rcTb.bottom - rcTb.top);
    if (tbH < 26) tbH = 26;

    int sbH = 0;
    if (g_showStatusBar) {
        GetWindowRect(g_hStatusBar, &rcStatus);
        sbH = rcStatus.bottom - rcStatus.top;
    }

    int topY = tbH + 2;
    int totalH = std::max<int>(120, (rcClient.bottom - rcClient.top) - topY - sbH);
    int totalW = rcClient.right - rcClient.left;

    int catW = g_showCatPane ? 205 : 0;
    int headerH = 20;

    if (g_showCatPane) {
        ShowWindow(g_hTreeCat, SW_SHOW);
        MoveWindow(g_hTreeCat, 2, topY + headerH, catW - 4, totalH - headerH - 2, TRUE);
    } else {
        ShowWindow(g_hTreeCat, SW_HIDE);
    }

    int rightX = g_showCatPane ? (catW + 3) : 2;
    int rightW = std::max<int>(200, totalW - rightX - 2);

    int outPaneH = g_showOutPane ? 155 : 0;
    int listH = std::max<int>(80, totalH - outPaneH - (g_showOutPane ? 3 : 0));

    MoveWindow(g_hListEvents, rightX, topY, rightW, listH, TRUE);

    if (g_showOutPane) {
        ShowWindow(g_hOutEdit, SW_SHOW);
        int outTopY = topY + listH + 3;
        int tabBarH = 21;
        int editH = std::max<int>(30, outPaneH - headerH - tabBarH - 2);
        MoveWindow(g_hOutEdit, rightX + 1, outTopY + headerH, rightW - 2, editH, TRUE);
    } else {
        ShowWindow(g_hOutEdit, SW_HIDE);
    }

    InvalidateRect(hWnd, nullptr, TRUE);
}

// Draws the Office2007/MFC-style dockable pane headers ("Category", "Output") and bottom tab strip ("Details", "Debug")
static void PaintDockablePaneChrome(HWND hWnd, HDC hdc) {
    RECT rcClient{}, rcTb{}, rcStatus{};
    GetClientRect(hWnd, &rcClient);
    GetWindowRect(g_hToolbar, &rcTb);
    int tbH = std::max<int>(26, rcTb.bottom - rcTb.top);
    int sbH = 0;
    if (g_showStatusBar) {
        GetWindowRect(g_hStatusBar, &rcStatus);
        sbH = rcStatus.bottom - rcStatus.top;
    }

    int topY = tbH + 2;
    int totalH = std::max<int>(120, (rcClient.bottom - rcClient.top) - topY - sbH);
    int totalW = rcClient.right - rcClient.left;
    int catW = g_showCatPane ? 205 : 0;
    int headerH = 20;

    HGDIOBJ hOldFont = SelectObject(hdc, g_hTahomaFont);
    SetBkMode(hdc, TRANSPARENT);

    auto drawPaneHeader = [&](RECT rcHdr, const wchar_t* title) {
        HBRUSH hBr = CreateSolidBrush(RGB(214, 226, 243));
        FillRect(hdc, &rcHdr, hBr);
        DeleteObject(hBr);

        HPEN hPen = CreatePen(PS_SOLID, 1, RGB(155, 175, 202));
        HGDIOBJ hOldPen = SelectObject(hdc, hPen);
        MoveToEx(hdc, rcHdr.left, rcHdr.top, nullptr);
        LineTo(hdc, rcHdr.right - 1, rcHdr.top);
        LineTo(hdc, rcHdr.right - 1, rcHdr.bottom - 1);
        LineTo(hdc, rcHdr.left, rcHdr.bottom - 1);
        LineTo(hdc, rcHdr.left, rcHdr.top);
        SelectObject(hdc, hOldPen);
        DeleteObject(hPen);

        SetTextColor(hdc, RGB(25, 45, 80));
        RECT rcText = rcHdr;
        rcText.left += 6;
        DrawTextW(hdc, title, -1, &rcText, DT_SINGLELINE | DT_VCENTER | DT_LEFT);

        RECT rcBtns = rcHdr;
        rcBtns.right -= 6;
        DrawTextW(hdc, L"\x25BE \x2715", -1, &rcBtns, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
    };

    if (g_showCatPane) {
        RECT rcCatHdr = { 2, topY, catW - 2, topY + headerH };
        drawPaneHeader(rcCatHdr, L"Category");
    }

    if (g_showOutPane) {
        int rightX = g_showCatPane ? (catW + 3) : 2;
        int rightW = std::max<int>(200, totalW - rightX - 2);
        int outPaneH = 155;
        int listH = std::max<int>(80, totalH - outPaneH - 3);
        int outTopY = topY + listH + 3;

        RECT rcOutHdr = { rightX, outTopY, rightX + rightW, outTopY + headerH };
        drawPaneHeader(rcOutHdr, L"Output");

        // Bottom Tab Strip: "|< < > >| Details | Debug"
        int tabBarY = outTopY + outPaneH - 21;
        RECT rcTabStrip = { rightX, tabBarY, rightX + rightW, outTopY + outPaneH };
        HBRUSH hBrStrip = CreateSolidBrush(RGB(236, 239, 244));
        FillRect(hdc, &rcTabStrip, hBrStrip);
        DeleteObject(hBrStrip);

        HPEN hPenBorder = CreatePen(PS_SOLID, 1, RGB(160, 172, 192));
        HGDIOBJ hOldP = SelectObject(hdc, hPenBorder);
        MoveToEx(hdc, rcTabStrip.left, rcTabStrip.top, nullptr);
        LineTo(hdc, rcTabStrip.right, rcTabStrip.top);

        // Draw navigation arrows "|<  <  >  >|"
        RECT rcNav = { rightX + 4, tabBarY + 2, rightX + 70, tabBarY + 20 };
        SetTextColor(hdc, RGB(80, 90, 105));
        DrawTextW(hdc, L"|\x25C4 \x25C4 \x25BA \x25BA|", -1, &rcNav, DT_SINGLELINE | DT_VCENTER | DT_LEFT);

        // Draw "Details" tab and "Debug" tab
        g_rcTabDetails = { rightX + 74, tabBarY + 1, rightX + 132, tabBarY + 20 };
        g_rcTabDebug   = { rightX + 133, tabBarY + 1, rightX + 188, tabBarY + 20 };

        auto drawTab = [&](RECT rcT, const wchar_t* label, bool active) {
            HBRUSH hBrT = CreateSolidBrush(active ? RGB(255, 255, 255) : RGB(222, 228, 238));
            FillRect(hdc, &rcT, hBrT);
            DeleteObject(hBrT);
            Rectangle(hdc, rcT.left, rcT.top - (active ? 1 : 0), rcT.right, rcT.bottom);
            SetTextColor(hdc, active ? RGB(0, 0, 0) : RGB(70, 80, 95));
            SelectObject(hdc, active ? g_hBoldFont : g_hTahomaFont);
            DrawTextW(hdc, label, -1, &rcT, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
        };

        drawTab(g_rcTabDetails, L"Details", g_outputTab == 0);
        drawTab(g_rcTabDebug,   L"Debug",   g_outputTab == 1);

        SelectObject(hdc, hOldP);
        DeleteObject(hPenBorder);
    }

    SelectObject(hdc, hOldFont);
}

static LRESULT CALLBACK MainFrameWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        // Proportional Tahoma font matching original SysTracer screenshot
        g_hTahomaFont = CreateFontW(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Tahoma");
        g_hBoldFont = CreateFontW(-11, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Tahoma");

        // Load original 15-icon Category & ListView ImageList (IDB_CATICONS326 = bmp_326.bmp)
        g_hImgCat = ImageList_LoadImageW(g_hInst, MAKEINTRESOURCEW(IDB_CATICONS326),
            16, 15, RGB(255, 255, 255), IMAGE_BITMAP, LR_CREATEDIBSECTION);

        // Load original 9-icon Toolbar ImageList (IDB_TOOLBAR310 = bmp_310.bmp)
        g_hImgToolbar = ImageList_LoadImageW(g_hInst, MAKEINTRESOURCEW(IDB_TOOLBAR310),
            16, 9, RGB(192, 192, 192), IMAGE_BITMAP, LR_CREATEDIBSECTION);

        // 1. Toolbar matching original Toolbar 310 + inline Find box + Next / Previous
        g_hToolbar = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
            WS_CHILD | WS_VISIBLE | TBSTYLE_FLAT | TBSTYLE_LIST | TBSTYLE_TOOLTIPS | CCS_TOP | CCS_NODIVIDER,
            0, 0, 0, 0, hWnd, (HMENU)IDC_TOOLBAR, g_hInst, nullptr);
        SendMessageW(g_hToolbar, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        SendMessageW(g_hToolbar, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_MIXEDBUTTONS);
        SendMessageW(g_hToolbar, TB_SETIMAGELIST, 0, (LPARAM)g_hImgToolbar);
        SendMessageW(g_hToolbar, TB_SETBITMAPSIZE, 0, MAKELONG(16, 15));
        SendMessageW(g_hToolbar, TB_SETBUTTONSIZE, 0, MAKELONG(23, 22));
        SendMessageW(g_hToolbar, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);

        INT_PTR iStrNext = SendMessageW(g_hToolbar, TB_ADDSTRINGW, 0, (LPARAM)L"Next");
        INT_PTR iStrPrev = SendMessageW(g_hToolbar, TB_ADDSTRINGW, 0, (LPARAM)L"Previous");

        TBBUTTON tbBtns[10] = {};
        // 0: Start Tracer (icon 0, compact icon-only button)
        tbBtns[0] = { 0, ID_TRACER_START, TBSTATE_ENABLED, BTNS_BUTTON | BTNS_AUTOSIZE, {0}, 0, -1 };
        // 1: Stop Tracer (icon 1, disabled initially when idle)
        tbBtns[1] = { 1, ID_TRACER_STOP,  0,               BTNS_BUTTON | BTNS_AUTOSIZE, {0}, 0, -1 };
        // 2: Separator
        tbBtns[2] = { 6, 0, 0, BTNS_SEP, {0}, 0, -1 };
        // 3: View Report (icon 2, compact icon-only button)
        tbBtns[3] = { 2, ID_VIEW_REPORT,  TBSTATE_ENABLED, BTNS_BUTTON | BTNS_AUTOSIZE, {0}, 0, -1 };
        // 4: Separator
        tbBtns[4] = { 6, 0, 0, BTNS_SEP, {0}, 0, -1 };
        // 5: Autoscroll (icon 3, compact toggle button)
        tbBtns[5] = { 3, ID_VIEW_AUTOSCROLL, TBSTATE_ENABLED | TBSTATE_CHECKED, BTNS_CHECK | BTNS_AUTOSIZE, {0}, 0, -1 };
        // 6: Clear Log (icon 4, compact icon-only button)
        tbBtns[6] = { 4, ID_EDIT_CLEAR,   TBSTATE_ENABLED, BTNS_BUTTON | BTNS_AUTOSIZE, {0}, 0, -1 };
        // 7: Separator slot for inline "Find [      ]"
        tbBtns[7] = { 122, 0, 0, BTNS_SEP, {0}, 0, -1 };
        // 8: Next (icon 7 + "Next")
        tbBtns[8] = { 7, ID_FIND_NEXT,    TBSTATE_ENABLED, BTNS_BUTTON | BTNS_AUTOSIZE | BTNS_SHOWTEXT, {0}, 0, iStrNext };
        // 9: Previous (icon 8 + "Previous")
        tbBtns[9] = { 8, ID_FIND_PREV,    TBSTATE_ENABLED, BTNS_BUTTON | BTNS_AUTOSIZE | BTNS_SHOWTEXT, {0}, 0, iStrPrev };

        SendMessageW(g_hToolbar, TB_ADDBUTTONSW, 10, (LPARAM)tbBtns);
        SendMessageW(g_hToolbar, TB_AUTOSIZE, 0, 0);

        // Place "Find" label and search box inside the toolbar separator slot (slot 7)
        RECT rcSep{};
        SendMessageW(g_hToolbar, TB_GETITEMRECT, 7, (LPARAM)&rcSep);
        g_hFindLabel = CreateWindowExW(0, L"STATIC", L"Find",
            WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
            rcSep.left + 4, rcSep.top + 2, 24, 18, g_hToolbar, nullptr, g_hInst, nullptr);
        SendMessageW(g_hFindLabel, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);

        g_hSearchEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            rcSep.left + 30, rcSep.top + 2, 88, 18, g_hToolbar, (HMENU)IDC_EDIT_SEARCH, g_hInst, nullptr);
        SendMessageW(g_hSearchEdit, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);

        // 2. Left Dockable "Category" TreeView
        g_hTreeCat = CreateWindowExW(WS_EX_CLIENTEDGE, WC_TREEVIEWW, L"",
            WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS | TVS_SHOWSELALWAYS,
            2, 42, 200, 500, hWnd, (HMENU)IDC_TREE_PROCS, g_hInst, nullptr);
        SendMessageW(g_hTreeCat, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);
        TreeView_SetImageList(g_hTreeCat, g_hImgCat, TVSIL_NORMAL);

        // 3. Main Top-Right 5-Column ListView (Time, PID, Process Path, Operation, Info)
        g_hListEvents = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_OWNERDATA,
            208, 28, 950, 420, hWnd, (HMENU)IDC_LIST_EVENTS, g_hInst, nullptr);
        ListView_SetExtendedListViewStyle(g_hListEvents, LVS_EX_FULLROWSELECT | LVS_EX_SUBITEMIMAGES | LVS_EX_DOUBLEBUFFER);
        SendMessageW(g_hListEvents, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);
        ListView_SetImageList(g_hListEvents, g_hImgCat, LVSIL_SMALL);

        LVCOLUMNW lvc{};
        lvc.mask = LVCF_TEXT | LVCF_WIDTH;
        lvc.cx = 105; lvc.pszText = (LPWSTR)L"Time";         ListView_InsertColumn(g_hListEvents, 0, &lvc);
        lvc.cx = 55;  lvc.pszText = (LPWSTR)L"PID";          ListView_InsertColumn(g_hListEvents, 1, &lvc);
        lvc.cx = 230; lvc.pszText = (LPWSTR)L"Process Path"; ListView_InsertColumn(g_hListEvents, 2, &lvc);
        lvc.cx = 130; lvc.pszText = (LPWSTR)L"Operation";    ListView_InsertColumn(g_hListEvents, 3, &lvc);
        lvc.cx = 620; lvc.pszText = (LPWSTR)L"Info";         ListView_InsertColumn(g_hListEvents, 4, &lvc);

        // 4. Bottom-Right Dockable "Output" Pane Edit Control
        g_hOutEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            208, 470, 950, 110, hWnd, (HMENU)IDC_OUT_EDIT, g_hInst, nullptr);
        SendMessageW(g_hOutEdit, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);

        // 5. Status Bar ("Ready" | "File log: X, Process log: Y, Registry log: Z, Network log: W, Threat log: T")
        g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr,
            WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
            0, 0, 0, 0, hWnd, (HMENU)IDC_STATUSBAR, g_hInst, nullptr);
        SendMessageW(g_hStatusBar, WM_SETFONT, (WPARAM)g_hTahomaFont, TRUE);
        int parts[2] = { 90, -1 };
        SendMessageW(g_hStatusBar, SB_SETPARTS, 2, (LPARAM)parts);
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)L"Ready");

        // 6. System Tray Icon
        g_nid.cbSize = sizeof(g_nid);
        g_nid.hWnd = hWnd;
        g_nid.uID = 1;
        g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        g_nid.uCallbackMessage = WM_TRAYICON;
        g_nid.hIcon = LoadIconW(g_hInst, MAKEINTRESOURCEW(IDI_MAINICON));
        wcscpy_s(g_nid.szTip, L"SysTracer");
        Shell_NotifyIconW(NIM_ADD, &g_nid);

        InitCategoryTreeStructure();
        UpdateStatusBarCounts();
        return 0;
    }

    case WM_SIZE:
        LayoutMainWindow(hWnd);
        return 0;

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hWnd, &ps);
        PaintDockablePaneChrome(hWnd, hdc);
        EndPaint(hWnd, &ps);
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HWND hCtrl = (HWND)lParam;
        if (hCtrl == g_hOutEdit) {
            SetBkColor((HDC)wParam, RGB(255, 255, 255));
            return (INT_PTR)GetStockObject(WHITE_BRUSH);
        }
        break;
    }

    case WM_LBUTTONDOWN: {
        POINT pt = { (short)LOWORD(lParam), (short)HIWORD(lParam) };
        if (g_showOutPane) {
            if (PtInRect(&g_rcTabDetails, pt) && g_outputTab != 0) {
                g_outputTab = 0;
                UpdateOutputPaneContent();
                InvalidateRect(hWnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_rcTabDebug, pt) && g_outputTab != 1) {
                g_outputTab = 1;
                UpdateOutputPaneContent();
                InvalidateRect(hWnd, nullptr, FALSE);
                return 0;
            }
        }
        break;
    }

    case WM_TRACER_EVENT: {
        size_t evIdx = (size_t)wParam;
        TraceEvent evCopy;
        bool visible = false;
        int newCount = 0;
        {
            std::lock_guard<std::mutex> lk(g_dataMutex);
            if (evIdx < g_allEvents.size()) {
                evCopy = g_allEvents[evIdx];
                if (MatchesTreeFilter(evCopy, g_activeFilter)) {
                    g_visibleEventIndices.push_back(evIdx);
                    visible = true;
                    newCount = (int)g_visibleEventIndices.size();
                }
            }
        }

        UpdateCategoryTreeForEvent(evCopy);

        if (visible && g_hListEvents) {
            ListView_SetItemCountEx(g_hListEvents, newCount, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
            if (g_settings.autoscroll && newCount > 0) {
                ListView_EnsureVisible(g_hListEvents, newCount - 1, FALSE);
            } else {
                InvalidateRect(g_hListEvents, nullptr, FALSE);
            }
        }

        if (evCopy.level == LEVEL_THREAT && g_settings.poptray) {
            g_nid.uFlags = NIF_INFO;
            wcscpy_s(g_nid.szInfoTitle, L"SysTracer Threat Detected");
            wcsncpy_s(g_nid.szInfo, (evCopy.operationStr + L": " + evCopy.infoStr).c_str(), _TRUNCATE);
            g_nid.dwInfoFlags = NIIF_WARNING;
            Shell_NotifyIconW(NIM_MODIFY, &g_nid);
        }
        UpdateStatusBarCounts();
        return 0;
    }

    case WM_TRACER_STOPPED:
        StopTracingSession();
        return 0;

    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lParam;
        if (nm->code == TTN_GETDISPINFO) {
            auto* ttdi = (LPNMTTDISPINFOW)lParam;
            switch (ttdi->hdr.idFrom) {
            case ID_TRACER_START:    wcscpy_s(ttdi->szText, L"Start Tracer"); break;
            case ID_TRACER_STOP:     wcscpy_s(ttdi->szText, L"Stop Tracer"); break;
            case ID_VIEW_REPORT:     wcscpy_s(ttdi->szText, L"View Report"); break;
            case ID_VIEW_AUTOSCROLL: wcscpy_s(ttdi->szText, L"Autoscroll"); break;
            case ID_EDIT_CLEAR:      wcscpy_s(ttdi->szText, L"Clear log"); break;
            case ID_FIND_NEXT:       wcscpy_s(ttdi->szText, L"Next"); break;
            case ID_FIND_PREV:       wcscpy_s(ttdi->szText, L"Previous"); break;
            }
            return 0;
        }
        if (nm->idFrom == IDC_LIST_EVENTS) {
            if (nm->code == LVN_GETDISPINFO) {
                auto* di = (NMLVDISPINFO*)lParam;
                std::lock_guard<std::mutex> lk(g_dataMutex);
                int row = di->item.iItem;
                if (row >= 0 && row < (int)g_visibleEventIndices.size()) {
                    const auto& ev = g_allEvents[g_visibleEventIndices[row]];
                    if ((di->item.mask & LVIF_IMAGE) && di->item.iSubItem == 0) {
                        di->item.iImage = ev.iconIndex;
                    }
                    if (di->item.mask & LVIF_TEXT) {
                        switch (di->item.iSubItem) {
                        case 0: wcsncpy_s(di->item.pszText, di->item.cchTextMax, ev.timeShort.c_str(), _TRUNCATE); break;
                        case 1: swprintf_s(di->item.pszText, di->item.cchTextMax, L"%lu", ev.pid); break;
                        case 2: wcsncpy_s(di->item.pszText, di->item.cchTextMax, ev.procPath.c_str(), _TRUNCATE); break;
                        case 3: wcsncpy_s(di->item.pszText, di->item.cchTextMax, ev.operationStr.c_str(), _TRUNCATE); break;
                        case 4: wcsncpy_s(di->item.pszText, di->item.cchTextMax, ev.infoStr.c_str(), _TRUNCATE); break;
                        }
                    }
                }
                return 0;
            }
            if (nm->code == LVN_ITEMCHANGED) {
                auto* nmlv = (LPNMLISTVIEW)lParam;
                if (nmlv->uNewState & LVIS_SELECTED) {
                    UpdateOutputPaneContent();
                }
                return 0;
            }
            if (nm->code == NM_RCLICK) {
                int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
                if (sel >= 0) {
                    // Exact MENU 119 from original SysTracer
                    HMENU hPop = CreatePopupMenu();
                    AppendMenuW(hPop, MF_STRING, ID_CTX_COPY,       L"&Copy\tCtrl+C");
                    AppendMenuW(hPop, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(hPop, MF_STRING, ID_CTX_JUMPTO,     L"Jump To");
                    AppendMenuW(hPop, MF_STRING, ID_CTX_FILEATTR,   L"File Attribute...");
                    AppendMenuW(hPop, MF_STRING, ID_CTX_SEARCH,     L"Search");
                    AppendMenuW(hPop, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(hPop, MF_STRING, ID_CTX_JUMPBACKUP, L"Jump To Backup");

                    POINT pt{};
                    GetCursorPos(&pt);
                    TrackPopupMenu(hPop, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, nullptr);
                    DestroyMenu(hPop);
                }
                return 0;
            }
        } else if (nm->idFrom == IDC_TREE_PROCS) {
            if (nm->code == TVN_SELCHANGEDW) {
                auto* nmtv = (LPNMTREEVIEWW)lParam;
                auto it = g_treeFilters.find(nmtv->itemNew.hItem);
                if (it != g_treeFilters.end()) {
                    g_activeFilter = it->second;
                    RebuildVisibleEventList();
                }
                return 0;
            }
            if (nm->code == NM_RCLICK) {
                // Exact MENU 317 from original SysTracer
                HMENU hPop = CreatePopupMenu();
                AppendMenuW(hPop, MF_STRING, ID_TREE_EXPANDALL,   L"Expand All");
                AppendMenuW(hPop, MF_STRING, ID_TREE_COLLAPSEALL, L"Collapse All");
                POINT pt{};
                GetCursorPos(&pt);
                TrackPopupMenu(hPop, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, nullptr);
                DestroyMenu(hPop);
                return 0;
            }
        }
        break;
    }

    case WM_COMMAND: {
        WORD id = LOWORD(wParam);
        switch (id) {
        case ID_TRACER_START:
        case ID_TRACER_ATTACH:
            if (ShowAttachTargetDialog(hWnd)) {
                StartTracingSession(g_attachRes.mode, g_attachRes.pid, g_attachRes.exePath, g_attachRes.exeArgs);
            }
            return 0;

        case ID_MONITOR_START:
        case ID_TRAY_START:
            StartTracingSession(MODE_ALL_PROCESSES, 0, L"", L"");
            return 0;

        case ID_TRACER_STOP:
        case ID_MONITOR_STOP:
        case ID_TRAY_STOP:
            StopTracingSession();
            return 0;

        case ID_EDIT_CLEAR: {
            {
                std::lock_guard<std::mutex> lk(g_dataMutex);
                g_allEvents.clear();
                g_visibleEventIndices.clear();
            }
            ListView_DeleteAllItems(g_hListEvents);
            InitCategoryTreeStructure();
            UpdateStatusBarCounts();
            SetWindowTextW(g_hOutEdit, L"");
            return 0;
        }

        case ID_VIEW_AUTOSCROLL:
            g_settings.autoscroll = !g_settings.autoscroll;
            CheckMenuItem(GetMenu(hWnd), ID_VIEW_AUTOSCROLL, g_settings.autoscroll ? MF_CHECKED : MF_UNCHECKED);
            SendMessageW(g_hToolbar, TB_CHECKBUTTON, ID_VIEW_AUTOSCROLL, MAKELONG(g_settings.autoscroll, 0));
            return 0;

        case ID_VIEW_CATPANE:
            g_showCatPane = !g_showCatPane;
            CheckMenuItem(GetMenu(hWnd), ID_VIEW_CATPANE, g_showCatPane ? MF_CHECKED : MF_UNCHECKED);
            LayoutMainWindow(hWnd);
            return 0;

        case ID_VIEW_OUTPANE:
            g_showOutPane = !g_showOutPane;
            CheckMenuItem(GetMenu(hWnd), ID_VIEW_OUTPANE, g_showOutPane ? MF_CHECKED : MF_UNCHECKED);
            LayoutMainWindow(hWnd);
            return 0;

        case ID_VIEW_STATUSBAR:
            g_showStatusBar = !g_showStatusBar;
            CheckMenuItem(GetMenu(hWnd), ID_VIEW_STATUSBAR, g_showStatusBar ? MF_CHECKED : MF_UNCHECKED);
            LayoutMainWindow(hWnd);
            return 0;

        case ID_VIEW_TOPMOST:
            g_isTopmost = !g_isTopmost;
            CheckMenuItem(GetMenu(hWnd), ID_VIEW_TOPMOST, g_isTopmost ? MF_CHECKED : MF_UNCHECKED);
            SetWindowPos(hWnd, g_isTopmost ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            return 0;

        case ID_TREE_EXPANDALL:
            ExpandOrCollapseTreeRecursive(g_hItemSystem, TVE_EXPAND);
            return 0;

        case ID_TREE_COLLAPSEALL:
            ExpandOrCollapseTreeRecursive(g_hItemSystem, TVE_COLLAPSE);
            TreeView_Expand(g_hTreeCat, g_hItemSystem, TVE_EXPAND);
            return 0;

        case ID_VIEW_REPORT: {
            if (g_isTracing.load()) {
                // STR 62282 from original SysTracer
                if (MessageBoxW(hWnd, L"Tracer is running. Making a report requires stopping the tracer.\nStop tracing and view report now?",
                                L"SysTracer", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                    StopTracingSession();
                } else {
                    return 0;
                }
            }
            std::wstring repPath = GenerateHtmlReport();
            ShellExecuteW(hWnd, L"open", repPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return 0;
        }

        case ID_VIEW_SETTINGS:
            ShowSettingsDialog(hWnd);
            return 0;

        case ID_FILE_OPEN_LOGDIR: {
            std::wstring dir = g_sessionLogDir.empty() ? g_settings.basedir : g_sessionLogDir;
            CreateDirectoryW(dir.c_str(), nullptr);
            ShellExecuteW(hWnd, L"open", L"explorer.exe", dir.c_str(), nullptr, SW_SHOWNORMAL);
            return 0;
        }

        case ID_FILE_SAVE_LOG: {
            wchar_t savePath[MAX_PATH] = L"tracer.log";
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"Log Files (*.log)\0*.log\0Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = savePath;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
            if (GetSaveFileNameW(&ofn)) {
                HANDLE hOut = CreateFileW(savePath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hOut != INVALID_HANDLE_VALUE) {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    for (const auto& ev : g_allEvents) {
                        std::string line = WideToUtf8(ev.formattedLogLine + L"\r\n");
                        DWORD wr = 0;
                        WriteFile(hOut, line.data(), (DWORD)line.size(), &wr, nullptr);
                    }
                    CloseHandle(hOut);
                }
            }
            return 0;
        }

        case ID_EDIT_FIND:
            SetFocus(g_hSearchEdit);
            return 0;

        case ID_FIND_NEXT:
            FindInListView(true);
            return 0;

        case ID_FIND_PREV:
            FindInListView(false);
            return 0;

        case ID_CTX_COPY: {
            int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
            if (sel >= 0) {
                std::wstring text;
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    if (sel < (int)g_visibleEventIndices.size()) {
                        const auto& ev = g_allEvents[g_visibleEventIndices[sel]];
                        text = ev.timeShort + L"\t" + std::to_wstring(ev.pid) + L"\t" +
                               ev.procPath + L"\t" + ev.operationStr + L"\t" + ev.infoStr;
                    }
                }
                if (!text.empty() && OpenClipboard(hWnd)) {
                    EmptyClipboard();
                    size_t cb = (text.size() + 1) * sizeof(wchar_t);
                    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, cb);
                    if (hMem) {
                        memcpy(GlobalLock(hMem), text.c_str(), cb);
                        GlobalUnlock(hMem);
                        SetClipboardData(CF_UNICODETEXT, hMem);
                    }
                    CloseClipboard();
                }
            }
            return 0;
        }

        case ID_CTX_JUMPTO: {
            int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
            if (sel >= 0) {
                TraceEvent ev;
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    if (sel < (int)g_visibleEventIndices.size()) {
                        ev = g_allEvents[g_visibleEventIndices[sel]];
                        ok = true;
                    }
                }
                if (ok) JumpToEventTarget(ev);
            }
            return 0;
        }

        case ID_CTX_FILEATTR: {
            int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
            if (sel >= 0) {
                std::wstring path;
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    if (sel < (int)g_visibleEventIndices.size()) {
                        const auto& ev = g_allEvents[g_visibleEventIndices[sel]];
                        path = (ev.category == CAT_FILE) ? ev.targetPath : ev.procPath;
                    }
                }
                ShowFilePropertiesDialog(path);
            }
            return 0;
        }

        case ID_CTX_SEARCH: {
            int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
            if (sel >= 0) {
                std::wstring target;
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    if (sel < (int)g_visibleEventIndices.size()) {
                        const auto& ev = g_allEvents[g_visibleEventIndices[sel]];
                        const wchar_t* fn = PathFindFileNameW(ev.targetPath.c_str());
                        target = (fn && *fn) ? fn : ev.targetPath;
                    }
                }
                std::wstring url = L"https://www.google.com/search?q=" + target;
                ShellExecuteW(hWnd, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            return 0;
        }

        case ID_CTX_JUMPBACKUP: {
            int sel = ListView_GetNextItem(g_hListEvents, -1, LVNI_SELECTED);
            if (sel >= 0) {
                std::wstring bkp;
                {
                    std::lock_guard<std::mutex> lk(g_dataMutex);
                    if (sel < (int)g_visibleEventIndices.size()) {
                        bkp = g_allEvents[g_visibleEventIndices[sel]].backupPath;
                    }
                }
                if (!bkp.empty()) {
                    std::wstring param = L"/select,\"" + bkp + L"\"";
                    ShellExecuteW(hWnd, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
                } else {
                    std::wstring bkpDir = (g_sessionLogDir.empty() ? g_settings.basedir : g_sessionLogDir) + L"\\backup";
                    CreateDirectoryW(bkpDir.c_str(), nullptr);
                    ShellExecuteW(hWnd, L"open", L"explorer.exe", bkpDir.c_str(), nullptr, SW_SHOWNORMAL);
                }
            }
            return 0;
        }

        case ID_HELP_USAGE:
            MessageBoxW(hWnd,
                L"SysTracer Command-Line Mode Usage:\n\n"
                L"  SysTracer64.exe --p=c:\\1.exe -k --t=20\n"
                L"  SysTracer64.exe --p filename   : monitor single executable file\n"
                L"  SysTracer64.exe --b=c:\\test    : monitor all executable files under c:\\test\n"
                L"  SysTracer64.exe --a=<pid>      : attach and monitor existing process by PID\n"
                L"  SysTracer64.exe --t=20         : monitor duration in seconds\n"
                L"  SysTracer64.exe --h | -h       : display help message",
                L"Command Line Usage - SysTracer", MB_ICONINFORMATION);
            return 0;

        case ID_HELP_ABOUT:
            MessageBoxW(hWnd,
                L"SysTracer Version 1.0.0.Build 11 (Native 64-Bit Edition)\n"
                L"Copyright (C) SysReveal Inc. All rights reserved.\n\n"
                L"http://www.sysreveal.com",
                L"About SysTracer", MB_ICONINFORMATION);
            return 0;

        case ID_TRAY_SHOW:
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
            return 0;

        case ID_APP_EXIT:
        case ID_TRAY_QUIT:
            DestroyWindow(hWnd);
            return 0;
        }
        break;
    }

    case WM_TRAYICON:
        if (lParam == WM_LBUTTONDBLCLK) {
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
        } else if (lParam == WM_RBUTTONUP) {
            // Exact MENU 316 (TrayIconPop) from original SysTracer
            HMENU hPop = CreatePopupMenu();
            AppendMenuW(hPop, MF_STRING, ID_TRAY_SHOW,  L"&Show Window");
            AppendMenuW(hPop, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(hPop, MF_STRING, ID_TRAY_START, L"&Start Monitor");
            AppendMenuW(hPop, MF_STRING, ID_TRAY_STOP,  L"&Stop Monitor");
            AppendMenuW(hPop, MF_STRING, ID_TRAY_QUIT,  L"Quit");
            POINT pt{};
            GetCursorPos(&pt);
            SetForegroundWindow(hWnd);
            TrackPopupMenu(hPop, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, nullptr);
            DestroyMenu(hPop);
        }
        return 0;

    case WM_DESTROY:
        StopTracingSession();
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        if (g_hImgCat) ImageList_Destroy(g_hImgCat);
        if (g_hImgToolbar) ImageList_Destroy(g_hImgToolbar);
        if (g_hTahomaFont) DeleteObject(g_hTahomaFont);
        if (g_hBoldFont) DeleteObject(g_hBoldFont);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ============================================================================
// Command-Line Mode (CmdMode.cpp)
// ============================================================================

static void PrintCliUsage() {
    wprintf(L"\nSysTracer (FortiTracer v1.0.0.11 Native 64-Bit Edition)\n");
    wprintf(L"Usage:\n");
    wprintf(L"  SysTracer64.exe --p=c:\\1.exe -k --t=20\n");
    wprintf(L"  SysTracer64.exe --p filename   : monitor single executable file\n");
    wprintf(L"  SysTracer64.exe --b=c:\\test    : monitor all executable files under c:\\test\n");
    wprintf(L"  SysTracer64.exe --a=<pid>      : attach and monitor existing process by PID\n");
    wprintf(L"  SysTracer64.exe --t=20         : monitor duration in seconds (default: 20)\n");
    wprintf(L"  SysTracer64.exe -k             : terminate target process when timer expires\n");
    wprintf(L"  SysTracer64.exe --h | -h       : display this help message\n\n");
}

static int RunCliMode(int argc, wchar_t** argv) {
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        AllocConsole();
    }
    FILE* fp = nullptr;
    freopen_s(&fp, "CONOUT$", "w", stdout);
    freopen_s(&fp, "CONERR$", "w", stderr);

    bool showHelp = false;
    bool killAfter = false;
    int durationSec = 20;
    std::wstring singleFile;
    std::wstring batchDir;
    DWORD attachPid = 0;

    for (int i = 1; i < argc; i++) {
        std::wstring arg = argv[i];
        if (arg == L"-h" || arg == L"--h" || arg == L"/?" || arg == L"--help") {
            showHelp = true;
        } else if (arg == L"-k" || arg == L"--k") {
            killAfter = true;
        } else if (arg.rfind(L"--p=", 0) == 0 || arg.rfind(L"-p=", 0) == 0) {
            singleFile = arg.substr(arg.find(L'=') + 1);
        } else if ((arg == L"--p" || arg == L"-p") && i + 1 < argc) {
            singleFile = argv[++i];
        } else if (arg.rfind(L"--b=", 0) == 0 || arg.rfind(L"-b=", 0) == 0) {
            batchDir = arg.substr(arg.find(L'=') + 1);
        } else if ((arg == L"--b" || arg == L"-b") && i + 1 < argc) {
            batchDir = argv[++i];
        } else if (arg.rfind(L"--a=", 0) == 0 || arg.rfind(L"-a=", 0) == 0) {
            attachPid = (DWORD)_wtoi(arg.substr(arg.find(L'=') + 1).c_str());
        } else if ((arg == L"--a" || arg == L"-a") && i + 1 < argc) {
            attachPid = (DWORD)_wtoi(argv[++i]);
        } else if (arg.rfind(L"--t=", 0) == 0 || arg.rfind(L"-t=", 0) == 0) {
            durationSec = _wtoi(arg.substr(arg.find(L'=') + 1).c_str());
        } else if ((arg == L"--t" || arg == L"-t") && i + 1 < argc) {
            durationSec = _wtoi(argv[++i]);
        }
    }

    if (showHelp) {
        PrintCliUsage();
        return 0;
    }

    if (durationSec <= 0) durationSec = 20;

    auto runOne = [&](TraceMode mode, DWORD pid, const std::wstring& exePath) {
        wprintf(L"[SysTracer64] Starting trace session for %d seconds...\n", durationSec);
        StartTracingSession(mode, pid, exePath, L"");
        Sleep((DWORD)durationSec * 1000);
        if (killAfter) {
            std::lock_guard<std::mutex> lk(g_dataMutex);
            for (DWORD tp : g_tracedPids) {
                HANDLE hKill = OpenProcess(PROCESS_TERMINATE, FALSE, tp);
                if (hKill) {
                    TerminateProcess(hKill, 0);
                    CloseHandle(hKill);
                }
            }
        }
        StopTracingSession();
        wprintf(L"[SysTracer64] Finished. Events captured: %zu. Report saved in: %s\\report.html\n",
                g_allEvents.size(), g_sessionLogDir.c_str());
    };

    if (!singleFile.empty()) {
        runOne(MODE_NEW_PROCESS, 0, singleFile);
    } else if (attachPid != 0) {
        runOne(MODE_EXISTING_PROCESS, attachPid, L"");
    } else if (!batchDir.empty()) {
        WIN32_FIND_DATAW fd{};
        std::wstring pattern = batchDir + L"\\*.exe";
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    runOne(MODE_NEW_PROCESS, 0, batchDir + L"\\" + fd.cFileName);
                }
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    } else {
        PrintCliUsage();
    }
    return 0;
}

// ============================================================================
// Entry Point (wWinMain)
// ============================================================================

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    g_hInst = hInstance;

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    LoadSettings();

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argc > 1 && lpCmdLine && wcslen(lpCmdLine) > 0) {
        int rc = RunCliMode(argc, argv);
        LocalFree(argv);
        WSACleanup();
        return rc;
    }
    if (argv) LocalFree(argv);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainFrameWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_MAINICON));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszMenuName = L"IDR_MAINMENU";
    wc.lpszClassName = L"SysTracer64MainFrame";
    RegisterClassExW(&wc);

    g_hMainWnd = CreateWindowExW(
        0, L"SysTracer64MainFrame",
        L"SysTracer",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 1280, 760,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    if (ShowAttachTargetDialog(g_hMainWnd)) {
        StartTracingSession(g_attachRes.mode, g_attachRes.pid, g_attachRes.exePath, g_attachRes.exeArgs);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN) {
            if (msg.hwnd == g_hSearchEdit && msg.wParam == VK_RETURN) {
                FindInListView(true);
                continue;
            }
            if ((GetKeyState(VK_CONTROL) & 0x8000) && msg.wParam == 'F') {
                SetFocus(g_hSearchEdit);
                continue;
            }
            if ((GetKeyState(VK_CONTROL) & 0x8000) && msg.wParam == 'P') {
                SendMessageW(g_hMainWnd, WM_COMMAND, ID_TRACER_STOP, 0);
                continue;
            }
            if ((GetKeyState(VK_CONTROL) & 0x8000) && msg.wParam == 'C') {
                SendMessageW(g_hMainWnd, WM_COMMAND, ID_CTX_COPY, 0);
                continue;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    CoUninitialize();
    WSACleanup();
    return (int)msg.wParam;
}
