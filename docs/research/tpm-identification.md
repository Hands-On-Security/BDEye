# Current-host TPM collection

Basis: **MICROSOFT_PUBLIC_DOCUMENTATION**, **PUBLIC_SPECIFICATION**, and
**INFERENCE** for vendor-based implementation hypotheses.

Native interfaces:

- [Tbsi_GetDeviceInfo](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo): version/presence. Four UINT32 output fields preserved; interface/revision fields documented as reserved are not promoted into topology claims.
- [TBS_CONTEXT_PARAMS2](https://learn.microsoft.com/en-us/windows/win32/api/tbs/ns-tbs-tbs_context_params2): includeTpm20 for a transient query context.
- [Tbsip_Submit_Command](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command): fixed TPM1.2/TPM2_GetCapability requests for public manufacturer/vendor/firmware properties only. No handles, credentials, sessions, PCR changes or state-changing commands.
- [GetSystemFirmwareTable](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable): bounded ACPI TPM2 table read. Signature, length and checksum precede interpretation; start-method raw value and complete table retained.

TBS is dynamically loaded from System32. Missing exports/components return
observations/warnings, never block disk inspection. Response fields use TPM big
endian, unlike FVE little endian. Transport status and TPM response code are
separate. Context handles are closed even if a query fails. Responses are bounded
and include the raw bytes for examiner review.

Manufacturer mappings live in bdeye-platform/data/manufacturers.json. Intel,
AMD, Qualcomm and discrete-TPM vendor hypotheses are labeled low confidence.
Manufacturer plus a generic ACPI interface is NOT sufficient for a high-confidence
firmware/discrete classification. SetupAPI SecurityDevices inventory now records hardware/compatible IDs, descriptions,
service, instance ID, manufacturer and location. CPUID supplies x86_64 CPU vendor;
SMBIOS supplies BIOS/system identity. All are observations, not proof of firmware state.
Matching manufacturer, explicit firmware-TPM device description and compatible CPU
observations can raise confidence to Medium. Generic MSFT0101 does not. No current
mapping claims High confidence. TPM 1.2 manufacturer/version capability responses
are parsed with strict tags, lengths, status and vendor-data bounds. No model
silently infers the original protector's hardware from an offline image.

Tests cover synthetic capability decoding/truncation. Windows code is cross-
compiled/checked but has not been executed against a TPM or WinPE. macOS returns
not applicable. Linux reports not implemented. The public capability protocol is
not a key-recovery interface.


SetupAPI is loaded dynamically from System32 and is optional. Firmware collection
continues if TBS is unavailable. The source of each observation is retained;
SecurityDevices entries are a class inventory and are not arbitrarily attributed
to a single TPM when multiple devices appear. Public query response bytes are
preserved. No TBS administrative or state-changing operation exists in this module.
