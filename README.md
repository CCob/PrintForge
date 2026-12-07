# PrintForge

PrintForge was released as part of the BlackHat EU 2026 talk, **"Who's fingerprint is it anyway? Three bypasses in Windows Hello ESS"**.

It is a proof of concept demonstrating how a privileged attacker can bypass the expected Windows Hello Enhanced Sign-in Security (ESS) biometric path and cause `NgcIso` to release a victim's SecureBio Secret Encryption Key (SEK). The attack does not require the victim's fingerprint, a fingerprint sensor, `BioIso`, `WbioSrvc`, or physical presence.

This repository is intended for security research and testing on systems you own or are explicitly authorised to assess.

## Attack chain

At a high level, PrintForge chains together weaknesses in how Windows Hello ESS imports secret stores and validates SecureBio authorisations:

1. The attacker reads the encrypted SecureBio material from a victim's Windows Hello container and creates a temporary attacker-controlled container.
2. The victim's encrypted SecureBio secret store is transplanted into that temporary container because the imported material is not adequately bound to its original container.
3. The attacker adds and authenticates a PIN protector for the temporary container, establishing a valid container context and obtaining the tickets needed for subsequent operations.
4. `NgcIso` is used to generate a SecureBio authorisation for the transplanted material. During validation, the system verifies that the authorisation was signed by a trusted VTL1 component but does not enforce that the signer was `BioIso`.
5. The self-generated authorisation is submitted back to `NgcIso`, which accepts it and releases the victim's SEK into the attacker-controlled container. The resulting tickets can then be used to perform operations with the victim's Windows Hello-protected keys, including signing with an enrolled Entra key where one is present.

The temporary container is removed after the proof of concept completes.

## Requirements

- An elevated Administrator context with `SeDebugPrivilege` and `SeImpersonatePrivilege`.
- A victim Windows Hello container with a SecureBio fingerprint protector.
- A supported Windows system with Windows Hello ESS enabled.

No fingerprint sensor is required to execute the proof of concept.

## Build

```powershell
dotnet publish PrintForge/PrintForge.csproj -c Release -r win-x64 `
  -p:PublishSingleFile=true -p:SelfContained=true `
  -p:IncludeNativeLibrariesForSelfExtract=true -o x64
```

Use `win-arm64` instead of `win-x64` for ARM64.

## Run

List Windows Hello containers and identify those with SecureBio configured:

```powershell
PrintForge.exe info
```

Run the proof of concept against an authorised test container:

```powershell
PrintForge.exe attack --victim-container "{CONTAINER-GUID}"
```

Use `--prt` to exercise the optional Entra Primary Refresh Token path on an authorised Entra-joined test system.
