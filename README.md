Simple DHCP test client for Windows

This program sends DHCPDISCOVER and DHCPREQUEST messages from Windows and prints the returned DHCP options.

## Build with MSVC

Open a Developer Command Prompt for Visual Studio, then run:

```powershell
cl /std:c++17 /EHsc /O2 /W4 main.cpp ws2_32.lib iphlpapi.lib /Fe:dhcptest.exe
```

Or run:

```cmd
build.bat
```

You can also build from PowerShell if the MSVC environment is already loaded.

If `cl` reports `fatal error C1083: Cannot open include file: 'winsock2.h'`, the Windows SDK headers are not installed or are not in the active build environment. Open Visual Studio Installer and install:

- MSVC C++ build tools
- Windows 10 SDK or Windows 11 SDK

Then use "x64 Native Tools Command Prompt for VS" or rerun `build.bat`.

## Run

Open an elevated Command Prompt or PowerShell and run:

```powershell
.\dhcptest.exe
```

The program binds to UDP port 68 and sends DHCP broadcast packets, so administrator privileges are usually required.

## Notes

- This is a Windows-only tool and uses Winsock plus the IP Helper API.
- It lists available network interfaces at startup, selects the first active non-loopback adapter by default, and lets you change the interface from the menu.
- The selected adapter controls the DHCP client MAC address and the socket's outbound interface.
- It names all DHCPv4/BOOTP option codes from the IANA registry and decodes common data types into readable values.
- It is a minimal educational/test utility; for production use, prefer a tested DHCP client library or a dedicated diagnostic tool.
