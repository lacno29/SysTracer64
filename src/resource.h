#pragma once

#define IDI_MAINICON            128
#define IDB_TOOLBAR310          310
#define IDB_CATICONS326         326
#define IDR_HTML_REPORT         330
#define IDR_DRIVER_KMNIFE64     328

// Menu & Command IDs matching original SysTracer.exe (MENU 128, 119, 316, 317)
#define ID_TRACER_START         0x8003
#define ID_EDIT_CLEAR           0x8008
#define ID_TRACER_STOP          0x8009
#define ID_MONITOR_STOP         0x800A
#define ID_EDIT_FIND            0x800C
#define ID_VIEW_REPORT          0x800D
#define ID_MONITOR_START        0x8011
#define ID_VIEW_SETTINGS        0x8015
#define ID_VIEW_AUTOSCROLL      0x8023
#define ID_TRACER_ATTACH        0x8028

#define ID_CTX_COPY             0xE122
#define ID_CTX_JUMPTO           0x802C
#define ID_CTX_FILEATTR         0x802D
#define ID_CTX_SEARCH           0x802E
#define ID_CTX_JUMPBACKUP       0x802F

#define ID_VIEW_TOPMOST         0x8035
#define ID_TRAY_SHOW            0x8036
#define ID_TRAY_START           0x8037
#define ID_TRAY_STOP            0x8038
#define ID_TRAY_QUIT            0x803D

#define ID_FIND_PREV            0x8047
#define ID_FIND_NEXT            0x8048

#define ID_TREE_EXPANDALL       0x804B
#define ID_TREE_COLLAPSEALL     0x804E
#define ID_OUT_SELECTALL        0x8050

#define ID_VIEW_STATUSBAR       0xE801
#define ID_VIEW_CATPANE         0xE802
#define ID_VIEW_OUTPANE         0xE803

#define ID_FILE_SAVE_LOG        1001
#define ID_FILE_OPEN_LOGDIR     1002
#define ID_APP_EXIT             0xE141
#define ID_HELP_USAGE           1050
#define ID_HELP_ABOUT           0xE140

// Control IDs
#define IDC_TOOLBAR             2001
#define IDC_STATUSBAR           2002
#define IDC_TREE_PROCS          2003
#define IDC_LIST_EVENTS         2004
#define IDC_EDIT_SEARCH         2040
#define IDC_OUT_EDIT            2050
#define IDC_BTN_TAB_DETAILS     2051
#define IDC_BTN_TAB_DEBUG       2052

// Custom Window Messages
#define WM_TRAYICON             (WM_USER + 100)
#define WM_TRACER_EVENT         (WM_USER + 101)
#define WM_TRACER_STOPPED       (WM_USER + 102)
