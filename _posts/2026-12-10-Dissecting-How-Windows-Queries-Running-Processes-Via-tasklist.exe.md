---
title: "Dissecting how Windows queries running processes via tasklist.exe"
date: 2026-12-10
categories: [windows, reverse engineering]
tags: [windows, reverse engineering]

---
# Overview of Tasklist.exe

`tasklist.exe` is a command line program designed to print information about all running processes on your computer. This information includes, Image Name, PID, Session Name, Session#, and Mem Usage. This can be seen below:  
![Example of tasklist being run without any arguments](../assets/images/2026-12-10-134746_hyprshot.png)
We also have 2 notable arguments to further customize this output and introduce system interactions not seen by default:
* /v (Verbose) expands output to also include CPU time, Window Title, Status, and User Name 
* /s (Remote System) to list running processes on a remote Windows machine over the network.

# Environment

* Target Binary: `C:\Windows\System32\tasklist.exe`
* SHA256: `62800679C55682F2F5F38B3DF9080D12480BEA78B5B8476EACE9DF014F353B14`
* Operating System: `Windows 11 Home (10.0.26300) running inside a QEMU virtual machine`
* Tooling: `Binary Ninja Personal (6.1.11314-dev) for static analysis without PDB symbols`

# Initial Hypothesis: Toolhelp32
When dissecting this program I expect to see it use functions from the [tlhelp32 header](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/). Specifically the symbols I am expecting to see in Binary Ninja are [CreateToolhelp32Snapshot](https://learn.microsoft.com/en-us/windows/win32/api/TlHelp32/nf-tlhelp32-createtoolhelp32snapshot) and [Process32First](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-process32first)/[Process32Next](https://learn.microsoft.com/en-us/windows/win32/api/TlHelp32/nf-tlhelp32-process32next). These would make the most sense to show up since this is the way they commonly show as an [example](https://learn.microsoft.com/en-us/windows/win32/toolhelp/taking-a-snapshot-and-viewing-processes) on how to get a snapshot of running processes and their information on the MSDN website. As well as the way I have gotten process information for my programs countless times.

# Static Import Analysis & Findings

Upon entering Binary Ninja, I checked the symbols tab where I noticed the functions in my hypothesis were not found.

![Binary Ninja Symbols List Missing Toolhelp32 Imports](../assets/images/2026-12-10-152844_hyprshot.png)

I also noticed there were not many recognizable alternative functions that could accomplish this task. Knowing that `tasklist.exe` must interact with the operating system somehow I also checked the Triage Summary for what DLLs were being statically loaded into `tasklist.exe` where I located two notable imports belonging to COM.

![COM Dlls](../assets/images/img.png)

`OLEAUT32.dll` and `api-ms-win-core-com-l1-1-0.dll` are interesting to be included here because they could be used to query information for all the processes running on our system. I then pivoted to the `GetProcAddress` symbol to see if any runtime dependencies were being loaded for the job. 
# Runtime Dependency Resolution
The initialization routine performs several setup tasks before ending with runtime dependency resolution. It loads `winsta.dll` into `arg1+0x100` via `LoadLibraryW`, and then we use that module address returned to load all of the WinStation functions dynamically.
![Dynamic Resolution of winsta.dll functions via LoadLibraryW and GetProcAddress](../assets/images/dynamic.png)

# Architecture Found: COM, WMI, Winsta.dll
In the same setup function, we can find other calls initializing the Component Object Model (COM). Specifically `CoInitializeEx` and `CoInitializeSecurity`. `CoInitializeEx` initializes the COM library for the calling thread, while `CoInitializeSecurity` configures the permissions required to communicate with Windows Management Instrumentation (WMI).

Using this knowledge that we are relying on COM and WMI, let's search our strings for the WQL query which we find:

`SELECT __PATH, ProcessId, CSName, Caption, SessionId, ThreadCount, WorkingSetSize, KernelModeTime, UserModeTime FROM Win32_Process`. 

These are all the fields `tasklist.exe` queries each process for. We can trace the field strings several calls deeper into the main execution flow which leads us to the routine that extracts each property from the returned WMI objects.
![getting the pointer](../assets/images/img_5.png)
`tasklist.exe` initializes a `VARIANT` structure to hold the selected field and requests the property via a `PWSTR` (such as `u"ProcessId"`) passed into the function. It then loads the `IWbemClassObject` interface pointer into `rdi` then dereferences its vtable pointer (`qword [rdi]`) into `rax` finally loading the function pointer found in `qword[rax+20]` into `r14` before making the indirect call. This method retrieves the queried property and returns it, where it is promptly copied into the initialized `VARIANT` via `VariantCopy`. `tasklist.exe` repeats this extraction for each requested field across a group of 5 processes at a time before flushing the formatted rows to `stdout` and repeating for the next batch of 5. Alongside this WMI loop, the dynamically resolved `winsta.dll` functions handle Terminal Services for `/v` to give the user session-level details. 

# Design Philosophy Behind These Decisions

After analysis of the capabilities of `tasklist.exe`, choosing Component Object Model and Windows Management Instrumentation makes way more sense in this scenario over the standard `tlhelp32` API. `CreateToolhelp32Snapshot` is strictly limited to local process snapshots which would not work cleanly with the ability required to support remote queries through `/s`. By choosing to use COM and WMI they have provided us with a program that can support local and remote systems through a single interface.

Furthermore, `tasklist.exe` is meant to be able to be used with other machines on your network which might include, server hardware which typically carries stripped down versions of Windows.  Statically requiring optional modules that may not exist on minimal systems would bloat the environment or cause the program to fail at launch until you install them. Instead, `tasklist.exe` handles missing external modules like `winsta.dll` gracefully by resolving them at runtime and handling cases where they are not available. This allows the binary to be future-proof and work on degraded Windows machines.
