# Getting Started with Windows

Required tools can be installed locally, or via a Docker Windows Container build image.

## Local Build Prerequisites

The following must be installed in order to build this project:

1. Git (e.g., [Git for Windows 64-bit](https://git-scm.com/download/win))
2. **Visual Studio 2022** - one of the following editions should be installed (once installed, upgrade to **v17.4.2 or later**):

   - [Download Visual Studio Community 2022](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Community&rel=17) (free)
   - [Download Visual Studio Professional 2022](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Professional&rel=17)
   - [Download Visual Studio Enterprise 2022](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Enterprise&rel=17)

   during the installation, select the following feature from the *Visual Studio Installer*:

   - `"Desktop development with C++"`
   - `"The Windows 10 or 11 SDK"`

   including the following *Spectre* library, which must be selected from the "*Individual components*" tab in the Visual Studio Installer:

   - `"MSVC v143 - VS 2022 C++ x64/x86 Spectre-mitigated libs (latest)"`

   The selected Windows SDK must include `makecat.exe`, which the build uses to generate the Windows extension catalog.
   If the tool is installed outside the standard Windows SDK location, set `MAKECAT_PATH` to its full path before building.

3. [WDK for Windows 11, version 22H2](https://go.microsoft.com/fwlink/?linkid=2196230) (version **10.0.22621.x**), including the
 "*Windows Driver Kit Visual Studio extension*" (make sure the "*Install Windows Driver Kit Visual Studio Extension*"
  check box is checked before completing the installer).
    >Note: as multiple versions of WDKs cannot coexist side-by-side, you may be asked to uninstall previous versions.

4. [Clang for Windows 64-bit](https://github.com/llvm/llvm-project/releases/download/llvmorg-11.0.1/LLVM-11.0.1-win64.exe) (version **11.0.1**).
 Note: clang versions 12 and higher are NOT yet supported, as they perform program optimizations that are incompatible with the PREVAIL verifier.
5. [NuGet Windows x86 Command-line](https://www.nuget.org/downloads) (version **6.31 or higher**), which can be installed to a location such as "C:\Program Files (x86)\NuGet\".
6. [Installing rustup on Windows](https://www.rust-lang.org/tools/install), to start using Rust, download the installer, then run the program and follow the default onscreen instructions.

You should add the paths to `git.exe` and `nuget.exe` to the Windows PATH environment variable after the software packages
 above have been installed.

## How to clone and build the project

This section outlines the steps to build, prepare and build this project.

### Cloning the project

1. ```git clone https://github.com/Azure/GuestProxyAgent.git```.
By default this will clone the project under the `GuestProxyAgent` directory.

### Build the project

1. Launch `Developer Command Prompt for VS 2022` with administrators permission.
2. Navigate to this repo root folder.
3. ```build.cmd```

The Windows build output includes an unsigned `GuestProxyAgentExtension.cat` generated from the extension handler scripts.
Microsoft production signing is applied later by the official release pipeline; catalogs from local and public CI builds
are not trusted production artifacts.

## Windows account group lookup

<!-- cspell:ignore APPPOOL -->

For accounts in the `NT AUTHORITY`, `NT SERVICE`, and `IIS APPPOOL` namespaces
(matched without regard to ASCII case), the agent compares the logon session's
SID with the direct members of each local group. This supports customer-configured
local-group membership for built-in service accounts, service virtual accounts,
and IIS application-pool identities without treating their namespaces as AD domains.
The existing special handling for SYSTEM logon IDs remains unchanged.

This lookup returns direct local-group membership only, not membership inherited
through other groups or the effective groups in a process token. Ordinary local
and domain accounts continue to use `NetUserGetLocalGroups` with indirect membership
enabled. Account and group names are decoded as UTF-16.

For `WORKGROUP\<machine>$` identities, the agent first preserves the ordinary
`NetUserGetLocalGroups` lookup, including indirect membership. If that call returns
the specific “no such domain” error 1355, the agent falls back to the direct
SID-based lookup above. Other statuses and other `WORKGROUP` identities retain
the ordinary lookup behavior and diagnostics.

The agent processes all enumeration pages. An enumeration failure is propagated
to the existing identity-error handling rather than returned as a successful empty
or partial group list. That existing handling can produce invalid-user claims;
it does not unconditionally deny every request. Membership enumeration is not an
atomic snapshot if groups change during the lookup. The existing five-minute user
cache can delay visibility of membership changes.

## Building with Docker

If you are prefer an isolated build environment, you can use the Windows Container build image.

> Windows Containers don't have full Docker feature support. Additionally, the image is very large at ~30GB.
> If either of these are concern, use the previous instructions.

```shell
cd docker/windows
docker-compose build
docker-compose up --detach
docker-compose exec gpawindev cmd
```

Within the attached container, the full build, all tests, and all packaging can be run with:

```shell
vs-init
build
```

> In certain Windows environments you may notice inordinately slow downloads during
> the docker image build. If you are in one of these edge cases, consider disabling RCS which [can potentially help](https://github.com/microsoft/Windows-Containers/issues/145):
> `powershell "Get-NetAdapterRSC | Disable-NetAdapterRSC"`

### Other tips

- If your setup is relying on OpenSSH for container communication, use a modern version of OpenSSH for better performance.
On Windows, this can be installed with `winget install -e --id Microsoft.OpenSSH.Beta`.
- Docker Desktop can only manage Windows or Linux containers at one time. Right-click on the Docker icon in the system
tray and select `Switch to windows containers...` or `Switch to linux containers...` as needed.
