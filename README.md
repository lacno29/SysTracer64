# SysTracer64

A modern, native 64-bit (x86_64) re-creation and enhancement of **SysTracer** (FortiTracer).

The original SysTracer utility was limited to 32-bit operating systems. **SysTracer64** is completely re-engineered from the ground up to support modern 64-bit Windows environments (Windows 10/11 and Windows Server), tracking both 64-bit and 32-bit (WOW64) processes without kernel drivers, while faithfully reproducing the original UI and workflow.

---

## ✨ Features

- **Native 64-bit & WOW64 Support**: Monitor native x64 and 32-bit WOW64 processes seamlessly.
- **Original UI Replication**:
  - Classic Office 2007/MFC-style dockable panes (`Category` sidebar and `Output` console).
  - Authentic category and toolbar icons extracted directly from the original resources.
  - Hierarchical file system and registry change trees (`Added`, `Modified`, `Deleted`, `Renamed`).
  - High-performance, virtualized 5-column event list (`Time`, `PID`, `Process Path`, `Operation`, `Info`) using proportional Tahoma font.
  - Interactive status bar with live log statistics (`File log`, `Process log`, `Registry log`, `Network log`, `Threat log`).
- **Comprehensive Subsystem Tracing**:
  - **Filesystem**: Real-time directory watching (`ReadDirectoryChangesW`) across system and user directories with automatic modified file backup and MD5 computation.
  - **Registry**: Real-time monitoring and snapshot diffing of sensitive persistence and configuration keys.
  - **Processes & Modules**: Dynamic tracking of process creation/exit and loaded DLL modules via Toolhelp32 snapshots.
  - **Services & Drivers**: Continuous detection of service and driver state transitions via Service Control Manager APIs.
  - **Network Activity**: Extended TCP table monitoring attributing active outbound connections to processes and protocol classification (HTTP, HTTPS, DNS, SMTP).
- **Threat Heuristics Engine**: Real-time suspicious activity alerts for persistence creation, script execution, temp binary spawns, and driver loading.
- **English HTML Report Generator**: Generates clean, responsive HTML reports (`report.html`, `sdata.js`, `gsdata.js`) summarizing system events, suspicious behaviors, and process breakdowns.
- **CLI & Batch Mode**: Support for command-line arguments to monitor single binaries, entire directories, or attached PIDs with automated termination.
- **Direct Navigation ("Jump To")**:
  - Jump directly to files in Windows Explorer (`/select`).
  - Native 64-bit programmatic navigation into Windows Registry Editor (`regedit.exe`).

---

## 🚀 Getting Started

### Prerequisites

- Windows 10 / 11 or Windows Server (x64)
- [Visual Studio 2022](https://visualstudio.microsoft.com/) (Community Edition or higher) with the **Desktop development with C++** workload.

### Building from Source

A convenient build script is provided:

1. Open PowerShell or Command Prompt.
2. Navigate to the repository root directory:
   ```cmd
   cd Systracer
   ```
3. Run the automated 64-bit build script:
   ```cmd
   build_x64.bat
   ```
4. The output binary `SysTracer64.exe` will be generated in the root directory.

---

## 🖥️ Usage

### GUI Mode
Simply run:
```cmd
SysTracer64.exe
```
1. Upon startup, the **Select Trace Target** dialog will appear.
2. Select whether to trace all running processes, attach to a running process by PID, or spawn a new binary.
3. Use the toolbar buttons to **Start**, **Stop**, **View Report**, toggle **Autoscroll**, **Clear log**, or search events.

### CLI Mode
SysTracer64 supports automated command-line execution:

```cmd
:: Monitor a single executable for 20 seconds, then kill it
SysTracer64.exe --p=c:\path\to\target.exe -k --t=20

:: Monitor all executables in a directory
SysTracer64.exe --b=c:\sample_folder --t=30

:: Attach to an existing running process by PID
SysTracer64.exe --a=1234 --t=15

:: Display help and usage options
SysTracer64.exe --h
```

---

## 📁 Repository Structure

```text
├── build_x64.bat        # Visual Studio MSVC x64 build script
├── src/
│   ├── SysTracer64.cpp  # Main application logic and subsystems
│   ├── SysTracer64.rc   # Windows resource definition script
│   ├── resource.h       # Resource identifiers
│   ├── report.html      # English HTML report template
│   ├── SysTracer.ico    # Application icon
│   └── res/
│       ├── bmp_310.bmp  # Toolbar icons
│       └── bmp_326.bmp  # Category and event list icons
└── README.md
```

---

## 📄 License

This project is created for educational, research, and binary analysis purposes. All original icon assets and designs are trademarks of their respective owners.
