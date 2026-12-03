<!-- generated-by: drivergate -->
# DriverGate comparison report

> Experimental static-analysis proof of concept. Conclusions are qualified review guidance, not statements that a driver is safe or malicious. Nothing was executed.

## 1. Review disposition

- **Category:** <code>unknown</code>
- **Structural assessment (ignoring threat intel):** <code>unknown</code>
- **Recommended disposition:** No applicable trusted reference: obtain a reference for this driver class before relying on comparison.
- **Composite score:** 0.562 (uncalibrated; not a probability)
- Rationale: reference not applicable: classification differs (execution\_mode: reference=kernel sample=user; framework: reference=wdm sample=not\_a\_driver; architectural\_role: reference=control\_device sample=not\_applicable; functional\_category: reference=software\_only sample=not\_applicable)

## 2. Binary identity

| | Reference | Sample |
|---|---|---|
| SHA-256 | <code>b163884fb390f2a8b22b340598c81b07b38d30293f9a403ad64e5e1aea0b5740</code> | <code>186edc9ed65e16233d30e5d817f97467d163bee91d12b819da6fe5c652211ea2</code> |
| Size (bytes) | 5120 | 15872 |
| Architecture | x86-64 | x86-64 |
| Canonical digest (prefix) | <code>a0169d2fca28ddac</code> | <code>5430f3b5762327d4</code> |
| Functions (canonical) | 4 | 46 |
| Imports | 8 | 42 |
| Signature blob present | false | false |
| Header checksum valid | true | true |
| Source | fixtures/bin/dg\_sample\_x64\_O2.sys | fixtures/bin/dg\_hello\_x64.exe |

Identical binary: false

## 3. Analysis toolchain

- DriverGate 0.1.0; matching: staged: role anchors -\> unique exact fingerprints -\> call-graph propagation -\> global greedy feature similarity
- Analysis config hash <code>18a36f1e999e0394</code>; scoring config hash <code>ff415a9fd38d2261</code>

## 4. Driver classification

- Reference: <code>kernel/wdm/control_device/software_only</code>
- Sample: <code>user/not_a_driver/not_applicable/not_applicable</code>
- Compatible: **false**; template: <code>kernel/wdm/control-device</code> (implemented)
- Mismatch: execution\_mode: reference=kernel sample=user
- Mismatch: framework: reference=wdm sample=not\_a\_driver
- Mismatch: architectural\_role: reference=control\_device sample=not\_applicable
- Mismatch: functional\_category: reference=software\_only sample=not\_applicable

## 5. Reference identity and trust

- Reference supplied as a file, not from the reference store; no trust metadata recorded.
- Trust in a reference does not imply it is free of vulnerabilities.

## 6. Analysis coverage

- unresolved indirect transfers: reference 0, sample 15
- decoded coverage: reference 930‰, sample 913‰
- Annotations: reference none (unavailable): 0 accepted, 0 flagged, 0 rejected; sample none (unavailable): 0 accepted, 0 flagged, 0 rejected

## 7. Known-threat intelligence (separate from structural analysis)

- Checked: false; database: -; records: 0
- No threat-intelligence database supplied; known-threat status was not checked.

## 8. Findings

### FND-001 [medium] Reference is not applicable to this sample

- **Observed:** Reference kernel/wdm/control\_device/software\_only vs sample user/not\_a\_driver/not\_applicable/not\_applicable: execution\_mode: reference=kernel sample=user; framework: reference=wdm sample=not\_a\_driver; architectural\_role: reference=control\_device sample=not\_applicable; functional\_category: reference=software\_only sample=not\_applicable
- **Why it matters:** Structural differences against an unrelated reference are expected and not meaningful as anomaly evidence.
- **Evidence:** <code>hdr:subsystem</code>

### FND-002 [medium] Function F-0923cac3c17c has no counterpart in the reference

- **Observed:** 33 instructions at RVA 0x27f0; roles \[\]; imports \[api-ms-win-crt-environment-l1-1-0.dll\!\_\_p\_\_environ, api-ms-win-crt-heap-l1-1-0.dll\!\_set\_new\_mode, api-ms-win-crt-runtime-l1-1-0.dll\!\_\_p\_\_\_argc, api-ms-win-crt-runtime-l1-1-0.dll\!\_\_p\_\_\_argv, api-ms-win-crt-runtime-l1-1-0.dll\!\_configure\_narrow\_argv, api-ms-win-crt-runtime-l1-1-0.dll\!\_initialize\_narrow\_environment\]; best candidate F-c16a1b781c0e (simi...
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000027f0</code>, <code>F-0923cac3c17c</code>, <code>imp:api-ms-win-crt-environment-l1-1-0.dll!__p__environ</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!_set_new_mode</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argc</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argv</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_configure_narrow_argv</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_initialize_narrow_environment</code>

### FND-003 [medium] Function F-0d2f73cf62bc has no counterpart in the reference

- **Observed:** 1 instructions at RVA 0x1460; roles \[\]; imports \[api-ms-win-crt-runtime-l1-1-0.dll\!\_crt\_atexit\]; best candidate F-c16a1b781c0e (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001460</code>, <code>F-0d2f73cf62bc</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit</code>

### FND-004 [medium] Function F-2623a2bd4a99 has no counterpart in the reference

- **Observed:** 19 instructions at RVA 0x2710; roles \[\]; imports \[api-ms-win-crt-stdio-l1-1-0.dll\!\_\_stdio\_common\_vfprintf\]; best candidate F-c16a1b781c0e (similarity 0.14)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002710</code>, <code>F-2623a2bd4a99</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vfprintf</code>

### FND-005 [medium] Function F-268aa263e378 has no counterpart in the reference

- **Observed:** 225 instructions at RVA 0x1910; roles \[\]; imports \[api-ms-win-crt-private-l1-1-0.dll\!memcpy, kernel32.dll\!VirtualProtect\]; best candidate F-94476bb269a6 (similarity 0.06)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001910</code>, <code>F-268aa263e378</code>, <code>imp:api-ms-win-crt-private-l1-1-0.dll!memcpy</code>, <code>imp:kernel32.dll!VirtualProtect</code>

### FND-006 [medium] Function F-5322c1619004 has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x1010; roles \[registered\_callback\_candidate\]; imports \[api-ms-win-crt-stdio-l1-1-0.dll\!fflush\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001010</code>, <code>F-5322c1619004</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!fflush</code>

### FND-007 [medium] Function F-672177badc59 has no counterpart in the reference

- **Observed:** 50 instructions at RVA 0x21f0; roles \[\]; imports \[api-ms-win-crt-heap-l1-1-0.dll\!free, kernel32.dll\!DeleteCriticalSection, kernel32.dll\!InitializeCriticalSection\]; best candidate F-94476bb269a6 (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000021f0</code>, <code>F-672177badc59</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!free</code>, <code>imp:kernel32.dll!DeleteCriticalSection</code>, <code>imp:kernel32.dll!InitializeCriticalSection</code>

### FND-008 [medium] Function F-77cc69b3ec63 has no counterpart in the reference

- **Observed:** 12 instructions at RVA 0x27c0; roles \[\]; imports \[api-ms-win-crt-runtime-l1-1-0.dll\!\_exit, api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000027c0</code>, <code>F-77cc69b3ec63</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_exit</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!__acrt_iob_func</code>

### FND-009 [medium] Function F-7c3013db7500 has no counterpart in the reference

- **Observed:** 69 instructions at RVA 0x1d00; roles \[\]; imports \[api-ms-win-crt-runtime-l1-1-0.dll\!signal\]; best candidate F-94476bb269a6 (similarity 0.11)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001d00</code>, <code>F-7c3013db7500</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!signal</code>

### FND-010 [medium] Function F-85ec37f9698f has no counterpart in the reference

- **Observed:** 34 instructions at RVA 0x2150; roles \[\]; imports \[api-ms-win-crt-heap-l1-1-0.dll\!free, kernel32.dll\!EnterCriticalSection, kernel32.dll\!LeaveCriticalSection\]; best candidate F-3bc931605ff7 (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002150</code>, <code>F-85ec37f9698f</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!free</code>, <code>imp:kernel32.dll!EnterCriticalSection</code>, <code>imp:kernel32.dll!LeaveCriticalSection</code>

### FND-011 [medium] Function F-943317a6d1d5 has no counterpart in the reference

- **Observed:** 45 instructions at RVA 0x2390; roles \[\]; imports \[api-ms-win-crt-string-l1-1-0.dll\!strlen, api-ms-win-crt-string-l1-1-0.dll\!strncmp\]; best candidate F-3bc931605ff7 (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002390</code>, <code>F-943317a6d1d5</code>, <code>imp:api-ms-win-crt-string-l1-1-0.dll!strlen</code>, <code>imp:api-ms-win-crt-string-l1-1-0.dll!strncmp</code>

### FND-012 [medium] Function F-9d9cfa8ad0e5 has no counterpart in the reference

- **Observed:** 222 instructions at RVA 0x1020; roles \[\]; imports \[api-ms-win-crt-heap-l1-1-0.dll\!malloc, api-ms-win-crt-locale-l1-1-0.dll\!\_configthreadlocale, api-ms-win-crt-private-l1-1-0.dll\!memcpy, api-ms-win-crt-runtime-l1-1-0.dll\!\_cexit, api-ms-win-crt-runtime-l1-1-0.dll\!\_crt\_atexit, api-ms-win-crt-runtime-l1-1-0.dll\!\_initterm, api-ms-win-crt-runtime-l1-1-0.dll\!\_initterm\_e, api-ms-win-crt-runtime-l1-1-0.dll...
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001020</code>, <code>F-9d9cfa8ad0e5</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!malloc</code>, <code>imp:api-ms-win-crt-locale-l1-1-0.dll!_configthreadlocale</code>, <code>imp:api-ms-win-crt-private-l1-1-0.dll!memcpy</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_cexit</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_initterm</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_initterm_e</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_set_app_type</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_set_invalid_parameter_handler</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!abort</code> (+7 more)

### FND-013 [medium] Function F-9e77f04c73bb has no counterpart in the reference

- **Observed:** 22 instructions at RVA 0x2750; roles \[\]; imports \[api-ms-win-crt-stdio-l1-1-0.dll\!\_\_stdio\_common\_vfprintf\]; best candidate F-c16a1b781c0e (similarity 0.13)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002750</code>, <code>F-9e77f04c73bb</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vfprintf</code>

### FND-014 [medium] Function F-a128d5446bf7 has no counterpart in the reference

- **Observed:** 74 instructions at RVA 0x1ea0; roles \[registered\_callback\_candidate\]; imports \[api-ms-win-crt-runtime-l1-1-0.dll\!signal\]; best candidate F-94476bb269a6 (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001ea0</code>, <code>F-a128d5446bf7</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!signal</code>

### FND-015 [medium] Function F-b464b5294ab0 has no counterpart in the reference

- **Observed:** 7 instructions at RVA 0x29c0; roles \[\]; imports \[api-ms-win-crt-stdio-l1-1-0.dll\!puts\]; best candidate F-c16a1b781c0e (similarity 0.13)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000029c0</code>, <code>F-b464b5294ab0</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!puts</code>

### FND-016 [medium] Function F-bd3849b0f33b has no counterpart in the reference

- **Observed:** 32 instructions at RVA 0x20b0; roles \[\]; imports \[api-ms-win-crt-heap-l1-1-0.dll\!calloc, kernel32.dll\!EnterCriticalSection, kernel32.dll\!LeaveCriticalSection\]; best candidate F-099b2fa1c59a (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000020b0</code>, <code>F-bd3849b0f33b</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!calloc</code>, <code>imp:kernel32.dll!EnterCriticalSection</code>, <code>imp:kernel32.dll!LeaveCriticalSection</code>

### FND-017 [medium] Function F-c0d69fbf4ca9 has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x1cf0; roles \[\]; imports \[api-ms-win-crt-math-l1-1-0.dll\!\_\_setusermatherr\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001cf0</code>, <code>F-c0d69fbf4ca9</code>, <code>imp:api-ms-win-crt-math-l1-1-0.dll!__setusermatherr</code>

### FND-018 [medium] Function F-c25355554d04 has no counterpart in the reference

- **Observed:** 87 instructions at RVA 0x17a0; roles \[\]; imports \[kernel32.dll\!GetLastError, kernel32.dll\!VirtualProtect, kernel32.dll\!VirtualQuery\]; best candidate F-94476bb269a6 (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000017a0</code>, <code>F-c25355554d04</code>, <code>imp:kernel32.dll!GetLastError</code>, <code>imp:kernel32.dll!VirtualProtect</code>, <code>imp:kernel32.dll!VirtualQuery</code>

### FND-019 [medium] Function F-c27e7a8007b6 has no counterpart in the reference

- **Observed:** 38 instructions at RVA 0x1640; roles \[registered\_callback\_candidate\]; imports \[api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func\]; best candidate F-099b2fa1c59a (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001640</code>, <code>F-c27e7a8007b6</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!__acrt_iob_func</code>

### FND-020 [medium] Function F-cc937e37d9b2 has no counterpart in the reference

- **Observed:** 33 instructions at RVA 0x2040; roles \[\]; imports \[kernel32.dll\!EnterCriticalSection, kernel32.dll\!GetLastError, kernel32.dll\!LeaveCriticalSection, kernel32.dll\!TlsGetValue\]; best candidate F-099b2fa1c59a (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002040</code>, <code>F-cc937e37d9b2</code>, <code>imp:kernel32.dll!EnterCriticalSection</code>, <code>imp:kernel32.dll!GetLastError</code>, <code>imp:kernel32.dll!LeaveCriticalSection</code>, <code>imp:kernel32.dll!TlsGetValue</code>

### FND-021 [medium] Function F-dd2b5785c612 has no counterpart in the reference

- **Observed:** 23 instructions at RVA 0x1740; roles \[\]; imports \[api-ms-win-crt-runtime-l1-1-0.dll\!abort, api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func\]; best candidate F-c16a1b781c0e (similarity 0.11)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001740</code>, <code>F-dd2b5785c612</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!abort</code>, <code>imp:api-ms-win-crt-stdio-l1-1-0.dll!__acrt_iob_func</code>

### FND-022 [low] Dispatch/IOCTL change: IOCTL 0x83372004 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-023 [low] Dispatch/IOCTL change: IOCTL 0x83372008 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-024 [low] Dispatch/IOCTL change: IOCTL 0x83376000 removed

- **Observed:** IOCTL code no longer handled
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-025 [low] Dispatch/IOCTL change: IRP\_MJ\_CLOSE removed

- **Observed:** reference handler F-c16a1b781c0e
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-026 [low] Dispatch/IOCTL change: IRP\_MJ\_CREATE removed

- **Observed:** reference handler F-c16a1b781c0e
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-027 [low] Dispatch/IOCTL change: IRP\_MJ\_DEVICE\_CONTROL removed

- **Observed:** reference handler F-94476bb269a6
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-028 [low] Dispatch/IOCTL change: unload routine removed

- **Observed:** F-099b2fa1c59a
- **Why it matters:** The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.

### FND-029 [low] Import set changed

- **Observed:** added \[api-ms-win-crt-environment-l1-1-0.dll\!\_\_p\_\_environ, api-ms-win-crt-heap-l1-1-0.dll\!\_set\_new\_mode, api-ms-win-crt-heap-l1-1-0.dll\!calloc, api-ms-win-crt-heap-l1-1-0.dll\!free, api-ms-win-crt-heap-l1-1-0.dll\!malloc, api-ms-win-crt-locale-l1-1-0.dll\!\_configthreadlocale, api-ms-win-crt-math-l1-1-0.dll\!\_\_setusermatherr, api-ms-win-crt-private-l1-1-0.dll\!\_\_C\_specific\_handler, api-ms-win-crt-privat...
- **Why it matters:** Imports define which kernel services the driver can call.
- **Evidence:** <code>imp:api-ms-win-crt-environment-l1-1-0.dll!__p__environ</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!_set_new_mode</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!calloc</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!free</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!malloc</code>, <code>imp:api-ms-win-crt-locale-l1-1-0.dll!_configthreadlocale</code>, <code>imp:api-ms-win-crt-math-l1-1-0.dll!__setusermatherr</code>, <code>imp:api-ms-win-crt-private-l1-1-0.dll!__C_specific_handler</code>, <code>imp:api-ms-win-crt-private-l1-1-0.dll!memcpy</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argc</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argv</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_cexit</code> (+30 more)

### FND-030 [low] Function F-2b4b790f54a8 has no counterpart in the reference

- **Observed:** 15 instructions at RVA 0x26d0; roles \[\]; imports \[\]; best candidate F-099b2fa1c59a (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000026d0</code>, <code>F-2b4b790f54a8</code>

### FND-031 [low] Function F-38e65a94f969 has no counterpart in the reference

- **Observed:** 37 instructions at RVA 0x2580; roles \[\]; imports \[\]; best candidate F-3bc931605ff7 (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002580</code>, <code>F-38e65a94f969</code>

### FND-032 [low] Function F-41d5280d7ff1 has no counterpart in the reference

- **Observed:** 51 instructions at RVA 0x2610; roles \[\]; imports \[\]; best candidate F-94476bb269a6 (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002610</code>, <code>F-41d5280d7ff1</code>

### FND-033 [low] Function F-4487e3d500e5 has no counterpart in the reference

- **Observed:** 6 instructions at RVA 0x1560; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001560</code>, <code>F-4487e3d500e5</code>

### FND-034 [low] Function F-4cdb4ec05fcb has no counterpart in the reference

- **Observed:** 33 instructions at RVA 0x2430; roles \[\]; imports \[\]; best candidate F-3bc931605ff7 (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002430</code>, <code>F-4cdb4ec05fcb</code>

### FND-035 [low] Function F-5157f4db415c has no counterpart in the reference

- **Observed:** 16 instructions at RVA 0x1490; roles \[registered\_callback\_candidate\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.11)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001490</code>, <code>F-5157f4db415c</code>

### FND-036 [low] Function F-523f2c808d22 has no counterpart in the reference

- **Observed:** 8 instructions at RVA 0x1420; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.16)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001420</code>, <code>F-523f2c808d22</code>

### FND-037 [low] Function F-52b9adf0d69a has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x1580; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001580</code>, <code>F-52b9adf0d69a</code>

### FND-038 [low] Function F-52b9adf0d69a-2 has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x1630; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001630</code>, <code>F-52b9adf0d69a-2</code>

### FND-039 [low] Function F-63b8c0b8d9e9 has no counterpart in the reference

- **Observed:** 13 instructions at RVA 0x24b0; roles \[\]; imports \[\]; best candidate F-099b2fa1c59a (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000024b0</code>, <code>F-63b8c0b8d9e9</code>

### FND-040 [low] Function F-705715ee6ff2 has no counterpart in the reference

- **Observed:** 6 instructions at RVA 0x1590; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001590</code>, <code>F-705715ee6ff2</code>

### FND-041 [low] Function F-7e2ad97021a7 has no counterpart in the reference

- **Observed:** 12 instructions at RVA 0x2310; roles \[\]; imports \[\]; best candidate F-099b2fa1c59a (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002310</code>, <code>F-7e2ad97021a7</code>

### FND-042 [low] Function F-803f4d73d29b has no counterpart in the reference

- **Observed:** 3 instructions at RVA 0x27b0; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.13)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000027b0</code>, <code>F-803f4d73d29b</code>

### FND-043 [low] Function F-83ac3a13e36a has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x2300; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002300</code>, <code>F-83ac3a13e36a</code>

### FND-044 [low] Function F-9a953d7b3184 has no counterpart in the reference

- **Observed:** 15 instructions at RVA 0x1cb0; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001cb0</code>, <code>F-9a953d7b3184</code>

### FND-045 [low] Function F-b46eb7820e5a has no counterpart in the reference

- **Observed:** 13 instructions at RVA 0x2550; roles \[\]; imports \[\]; best candidate F-099b2fa1c59a (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002550</code>, <code>F-b46eb7820e5a</code>

### FND-046 [low] Function F-c64aa86ee8fd has no counterpart in the reference

- **Observed:** 36 instructions at RVA 0x15b0; roles \[\]; imports \[\]; best candidate F-3bc931605ff7 (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000015b0</code>, <code>F-c64aa86ee8fd</code>

### FND-047 [low] Function F-c9880b7aafd3 has no counterpart in the reference

- **Observed:** 1 instructions at RVA 0x29e0; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000029e0</code>, <code>F-c9880b7aafd3</code>

### FND-048 [low] Function F-cb5eb0200a18 has no counterpart in the reference

- **Observed:** 30 instructions at RVA 0x24e0; roles \[\]; imports \[\]; best candidate F-3bc931605ff7 (similarity 0.08)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000024e0</code>, <code>F-cb5eb0200a18</code>

### FND-049 [low] Function F-cbd6136d7776 has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x1470; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001470</code>, <code>F-cbd6136d7776</code>

### FND-050 [low] Function F-d709db551ae9 has no counterpart in the reference

- **Observed:** 2 instructions at RVA 0x27a0; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.12)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000027a0</code>, <code>F-d709db551ae9</code>

### FND-051 [low] Function F-ef0edccda86b has no counterpart in the reference

- **Observed:** 1 instructions at RVA 0x1000; roles \[registered\_callback\_candidate\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001000</code>, <code>F-ef0edccda86b</code>

### FND-052 [low] Function F-ef0edccda86b-2 has no counterpart in the reference

- **Observed:** 1 instructions at RVA 0x1480; roles \[\]; imports \[\]; best candidate F-c16a1b781c0e (similarity 0.10)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00001480</code>, <code>F-ef0edccda86b-2</code>

### FND-053 [low] Function F-f622770ca420 has no counterpart in the reference

- **Observed:** 34 instructions at RVA 0x14e0; roles \[\]; imports \[\]; best candidate F-3bc931605ff7 (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x000014e0</code>, <code>F-f622770ca420</code>

### FND-054 [low] Function F-f873a840af78 has no counterpart in the reference

- **Observed:** 23 instructions at RVA 0x2340; roles \[\]; imports \[\]; best candidate F-099b2fa1c59a (similarity 0.09)
- **Why it matters:** Added code can implement additional responsibilities; it may also result from compiler outlining.
- **Evidence:** <code>fn:0x00002340</code>, <code>F-f873a840af78</code>

### FND-055 [low] Reference function F-099b2fa1c59a has no counterpart in the sample

- **Observed:** 18 instructions; roles \[resource\_cleanup, unload\_routine\]; best candidate F-5157f4db415c (similarity 0.10)
- **Why it matters:** Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.
- **Evidence:** <code>fn:0x00001000</code>, <code>F-099b2fa1c59a</code>

### FND-056 [low] Reference function F-94476bb269a6 has no counterpart in the sample

- **Observed:** 90 instructions; roles \[dispatch:IRP\_MJ\_DEVICE\_CONTROL, request\_completion\]; best candidate F-a128d5446bf7 (similarity 0.12)
- **Why it matters:** Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.
- **Evidence:** <code>fn:0x00001050</code>, <code>F-94476bb269a6</code>

### FND-057 [low] Reference function F-c16a1b781c0e has no counterpart in the sample

- **Observed:** 9 instructions; roles \[dispatch:IRP\_MJ\_CLOSE, dispatch:IRP\_MJ\_CREATE, request\_completion\]; best candidate F-523f2c808d22 (similarity 0.16)
- **Why it matters:** Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.
- **Evidence:** <code>fn:0x000011d0</code>, <code>F-c16a1b781c0e</code>

### FND-058 [info] Capability cap:device\_interface no longer present

- **Observed:** Creates or removes device objects and user-visible symbolic links
- **Why it matters:** Removed functionality is usually benign but changes the expected behaviour profile.
- **Evidence:** <code>imp:ntoskrnl.exe!IoCreateDevice</code>, <code>imp:ntoskrnl.exe!IoCreateSymbolicLink</code>, <code>imp:ntoskrnl.exe!IoDeleteDevice</code>, <code>imp:ntoskrnl.exe!IoDeleteSymbolicLink</code>

### FND-059 [info] Capability cap:irp\_processing no longer present

- **Observed:** Completes or forwards I/O request packets
- **Why it matters:** Removed functionality is usually benign but changes the expected behaviour profile.
- **Evidence:** <code>imp:ntoskrnl.exe!IofCompleteRequest</code>

### FND-060 [info] Capability cap:pool\_memory no longer present

- **Observed:** Allocates or frees kernel pool memory
- **Why it matters:** Removed functionality is usually benign but changes the expected behaviour profile.
- **Evidence:** <code>imp:ntoskrnl.exe!ExAllocatePoolWithTag</code>, <code>imp:ntoskrnl.exe!ExFreePoolWithTag</code>

### FND-061 [info] New capability cap:uncategorized\_imports

- **Observed:** Imports not covered by the capability catalogue (low)
- **Why it matters:** New reachable kernel functionality widens what the driver can do and what an attacker could abuse.
- **Evidence:** <code>imp:api-ms-win-crt-environment-l1-1-0.dll!__p__environ</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!_set_new_mode</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!calloc</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!free</code>, <code>imp:api-ms-win-crt-heap-l1-1-0.dll!malloc</code>, <code>imp:api-ms-win-crt-locale-l1-1-0.dll!_configthreadlocale</code>, <code>imp:api-ms-win-crt-math-l1-1-0.dll!__setusermatherr</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argc</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!__p___argv</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_cexit</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_configure_narrow_argv</code>, <code>imp:api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit</code> (+27 more)

### FND-062 [info] 1 matched function(s) differ in normalised structure

- **Observed:** F-3bc931605ff7 -\> F-d2e9a0aa391e \[role\_anchor confirmed\]: import calls removed: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!RtlInitUnicodeString; constants removed: 0x100, 0x10002, 0x70536744, 0x8337, 0xc000009a, 0xffffff7f; string references removed: \\Device\\DgSample, ...
- **Why it matters:** Changes inside corresponding functions may be compiler variation or modified logic; inspect the listed feature deltas.
- **Evidence:** <code>fn:0x00001200</code>, <code>fn:0x00001440</code>

## 9. Structural differences

Functions: reference 4, sample 46; matched 1 (identical normalised code 0, identical raw bytes 0, changed 1, uncertain 0); added 45; removed 3.

| Reference | Sample | Method | Certainty | Similarity | Differences |
|---|---|---|---|---|---|
| <code>F-3bc931605ff7</code> @0x1200 | <code>F-d2e9a0aa391e</code> @0x1440 | role_anchor | confirmed | 0.052 | import calls removed: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!RtlInitUnicodeString; constants removed: 0x100, 0x10002, 0x70536744, 0x8337, 0xc000009a, 0xffffff7f; string references removed: \\Device\\DgSample, \\DosDevices\\DgSample; roles removed: device\_initialization... |

**Added functions (sample only):**

- <code>F-0923cac3c17c</code> @0x27f0: 33 instructions, roles [], imports [api-ms-win-crt-environment-l1-1-0.dll\!\_\_p\_\_environ, api-ms-win-crt-heap-l1-1-0.dll\!\_set\_new\_mode, api-ms-win-crt-runtime-l1-1-0.dll\!\_\_p\_\_\_argc, api-ms-win-crt-runtime-l1-1-0.dll\!\_\_p\_\_\_argv, api-ms-win-crt-runtime-l1-1-0.dll\!\_configure\_narrow\_argv, api-ms-win-crt-runtime-l1-1-0.dll\!\_initialize\_narrow\_environment]
- <code>F-0d2f73cf62bc</code> @0x1460: 1 instructions, roles [], imports [api-ms-win-crt-runtime-l1-1-0.dll\!\_crt\_atexit]
- <code>F-2623a2bd4a99</code> @0x2710: 19 instructions, roles [], imports [api-ms-win-crt-stdio-l1-1-0.dll\!\_\_stdio\_common\_vfprintf]
- <code>F-268aa263e378</code> @0x1910: 225 instructions, roles [], imports [api-ms-win-crt-private-l1-1-0.dll\!memcpy, kernel32.dll\!VirtualProtect]
- <code>F-2b4b790f54a8</code> @0x26d0: 15 instructions, roles [], imports []
- <code>F-38e65a94f969</code> @0x2580: 37 instructions, roles [], imports []
- <code>F-41d5280d7ff1</code> @0x2610: 51 instructions, roles [], imports []
- <code>F-4487e3d500e5</code> @0x1560: 6 instructions, roles [], imports []
- <code>F-4cdb4ec05fcb</code> @0x2430: 33 instructions, roles [], imports []
- <code>F-5157f4db415c</code> @0x1490: 16 instructions, roles [registered\_callback\_candidate], imports []
- <code>F-523f2c808d22</code> @0x1420: 8 instructions, roles [], imports []
- <code>F-52b9adf0d69a</code> @0x1580: 2 instructions, roles [], imports []
- <code>F-52b9adf0d69a-2</code> @0x1630: 2 instructions, roles [], imports []
- <code>F-5322c1619004</code> @0x1010: 2 instructions, roles [registered\_callback\_candidate], imports [api-ms-win-crt-stdio-l1-1-0.dll\!fflush]
- <code>F-63b8c0b8d9e9</code> @0x24b0: 13 instructions, roles [], imports []
- <code>F-672177badc59</code> @0x21f0: 50 instructions, roles [], imports [api-ms-win-crt-heap-l1-1-0.dll\!free, kernel32.dll\!DeleteCriticalSection, kernel32.dll\!InitializeCriticalSection]
- <code>F-705715ee6ff2</code> @0x1590: 6 instructions, roles [], imports []
- <code>F-77cc69b3ec63</code> @0x27c0: 12 instructions, roles [], imports [api-ms-win-crt-runtime-l1-1-0.dll\!\_exit, api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func]
- <code>F-7c3013db7500</code> @0x1d00: 69 instructions, roles [], imports [api-ms-win-crt-runtime-l1-1-0.dll\!signal]
- <code>F-7e2ad97021a7</code> @0x2310: 12 instructions, roles [], imports []
- <code>F-803f4d73d29b</code> @0x27b0: 3 instructions, roles [], imports []
- <code>F-83ac3a13e36a</code> @0x2300: 2 instructions, roles [], imports []
- <code>F-85ec37f9698f</code> @0x2150: 34 instructions, roles [], imports [api-ms-win-crt-heap-l1-1-0.dll\!free, kernel32.dll\!EnterCriticalSection, kernel32.dll\!LeaveCriticalSection]
- <code>F-943317a6d1d5</code> @0x2390: 45 instructions, roles [], imports [api-ms-win-crt-string-l1-1-0.dll\!strlen, api-ms-win-crt-string-l1-1-0.dll\!strncmp]
- <code>F-9a953d7b3184</code> @0x1cb0: 15 instructions, roles [], imports []
- <code>F-9d9cfa8ad0e5</code> @0x1020: 222 instructions, roles [], imports [api-ms-win-crt-heap-l1-1-0.dll\!malloc, api-ms-win-crt-locale-l1-1-0.dll\!\_configthreadlocale, api-ms-win-crt-private-l1-1-0.dll\!memcpy, api-ms-win-crt-runtime-l1-1-0.dll\!\_cexit, api-ms-win-crt-runtime-l1-1-0.dll\!\_crt\_atexit, api-ms-win-crt-runtime-l1-1-0.dll\!\_initterm, api-ms-win-crt-runtime-l1-1-0.dll\!\_initterm\_e, api-ms-win-crt-runtime-l1-1-0.dll\!\_set\_app\_type, api-ms-win-crt-runtime-l1-1-0.dll\!\_...]
- <code>F-9e77f04c73bb</code> @0x2750: 22 instructions, roles [], imports [api-ms-win-crt-stdio-l1-1-0.dll\!\_\_stdio\_common\_vfprintf]
- <code>F-a128d5446bf7</code> @0x1ea0: 74 instructions, roles [registered\_callback\_candidate], imports [api-ms-win-crt-runtime-l1-1-0.dll\!signal]
- <code>F-b464b5294ab0</code> @0x29c0: 7 instructions, roles [], imports [api-ms-win-crt-stdio-l1-1-0.dll\!puts]
- <code>F-b46eb7820e5a</code> @0x2550: 13 instructions, roles [], imports []
- <code>F-bd3849b0f33b</code> @0x20b0: 32 instructions, roles [], imports [api-ms-win-crt-heap-l1-1-0.dll\!calloc, kernel32.dll\!EnterCriticalSection, kernel32.dll\!LeaveCriticalSection]
- <code>F-c0d69fbf4ca9</code> @0x1cf0: 2 instructions, roles [], imports [api-ms-win-crt-math-l1-1-0.dll\!\_\_setusermatherr]
- <code>F-c25355554d04</code> @0x17a0: 87 instructions, roles [], imports [kernel32.dll\!GetLastError, kernel32.dll\!VirtualProtect, kernel32.dll\!VirtualQuery]
- <code>F-c27e7a8007b6</code> @0x1640: 38 instructions, roles [registered\_callback\_candidate], imports [api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func]
- <code>F-c64aa86ee8fd</code> @0x15b0: 36 instructions, roles [], imports []
- <code>F-c9880b7aafd3</code> @0x29e0: 1 instructions, roles [], imports []
- <code>F-cb5eb0200a18</code> @0x24e0: 30 instructions, roles [], imports []
- <code>F-cbd6136d7776</code> @0x1470: 2 instructions, roles [], imports []
- <code>F-cc937e37d9b2</code> @0x2040: 33 instructions, roles [], imports [kernel32.dll\!EnterCriticalSection, kernel32.dll\!GetLastError, kernel32.dll\!LeaveCriticalSection, kernel32.dll\!TlsGetValue]
- <code>F-d709db551ae9</code> @0x27a0: 2 instructions, roles [], imports []
- <code>F-dd2b5785c612</code> @0x1740: 23 instructions, roles [], imports [api-ms-win-crt-runtime-l1-1-0.dll\!abort, api-ms-win-crt-stdio-l1-1-0.dll\!\_\_acrt\_iob\_func]
- <code>F-ef0edccda86b</code> @0x1000: 1 instructions, roles [registered\_callback\_candidate], imports []
- <code>F-ef0edccda86b-2</code> @0x1480: 1 instructions, roles [], imports []
- <code>F-f622770ca420</code> @0x14e0: 34 instructions, roles [], imports []
- <code>F-f873a840af78</code> @0x2340: 23 instructions, roles [], imports []

**Removed functions (reference only):**

- <code>F-099b2fa1c59a</code> @0x1000: 18 instructions, roles [resource\_cleanup, unload\_routine], imports [ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!RtlInitUnicodeString]
- <code>F-94476bb269a6</code> @0x1050: 90 instructions, roles [dispatch:IRP\_MJ\_DEVICE\_CONTROL, request\_completion], imports [ntoskrnl.exe\!IofCompleteRequest]
- <code>F-c16a1b781c0e</code> @0x11d0: 9 instructions, roles [dispatch:IRP\_MJ\_CLOSE, dispatch:IRP\_MJ\_CREATE, request\_completion], imports [ntoskrnl.exe\!IofCompleteRequest]

**Call-graph changes:**

- added <code>F-2623a2bd4a99</code> -> <code>F-d709db551ae9</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-268aa263e378</code> -> <code>F-2b4b790f54a8</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-268aa263e378</code> -> <code>F-63b8c0b8d9e9</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-268aa263e378</code> -> <code>F-c25355554d04</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-268aa263e378</code> -> <code>F-dd2b5785c612</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-4487e3d500e5</code> -> <code>F-f622770ca420</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-523f2c808d22</code> -> <code>F-9d9cfa8ad0e5</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-672177badc59</code> -> <code>F-83ac3a13e36a</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-672177badc59</code> -> <code>F-cc937e37d9b2</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-705715ee6ff2</code> -> <code>F-672177badc59</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-77cc69b3ec63</code> -> <code>F-9e77f04c73bb</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-0923cac3c17c</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-268aa263e378</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-4487e3d500e5</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-52b9adf0d69a</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-77cc69b3ec63</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-803f4d73d29b</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-83ac3a13e36a</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-b464b5294ab0</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9d9cfa8ad0e5</code> -> <code>F-c0d69fbf4ca9</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-9e77f04c73bb</code> -> <code>F-d709db551ae9</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-b464b5294ab0</code> -> <code>F-4487e3d500e5</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c25355554d04</code> -> <code>F-4cdb4ec05fcb</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c25355554d04</code> -> <code>F-b46eb7820e5a</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c25355554d04</code> -> <code>F-dd2b5785c612</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c27e7a8007b6</code> -> <code>F-9e77f04c73bb</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c64aa86ee8fd</code> -> <code>F-672177badc59</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-c9880b7aafd3</code> -> <code>F-cbd6136d7776</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-cbd6136d7776</code> -> <code>F-0d2f73cf62bc</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-d2e9a0aa391e</code> -> <code>F-9d9cfa8ad0e5</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-dd2b5785c612</code> -> <code>F-2623a2bd4a99</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-dd2b5785c612</code> -> <code>F-9e77f04c73bb</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- added <code>F-f622770ca420</code> -> <code>F-0d2f73cf62bc</code> (uncertain; endpoint has no counterpart in reference (added or outlined function))
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!ExAllocatePoolWithTag</code> (confirmed; matched to sample F-d2e9a0aa391e)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!ExFreePoolWithTag</code> (confirmed; matched to sample F-d2e9a0aa391e)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoCreateDevice</code> (confirmed; matched to sample F-d2e9a0aa391e)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoCreateSymbolicLink</code> (confirmed; matched to sample F-d2e9a0aa391e)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!IoDeleteDevice</code> (confirmed; matched to sample F-d2e9a0aa391e)
- removed <code>F-3bc931605ff7</code> -> <code>import:ntoskrnl.exe!RtlInitUnicodeString</code> (confirmed; matched to sample F-d2e9a0aa391e)

## 10. Capability differences

- added <code>cap:uncategorized_imports</code> (low)
- removed <code>cap:device_interface</code> (low)
- removed <code>cap:irp_processing</code> (low)
- removed <code>cap:pool_memory</code> (low)

## 11. Interface differences

- Imports added: api-ms-win-crt-environment-l1-1-0.dll\!\_\_p\_\_environ, api-ms-win-crt-heap-l1-1-0.dll\!\_set\_new\_mode, api-ms-win-crt-heap-l1-1-0.dll\!calloc, api-ms-win-crt-heap-l1-1-0.dll\!free, api-ms-win-crt-heap-l1-1-0.dll\!malloc, api-ms-win-crt-locale-l1-1-0.dll\!\_configthreadlocale, api-ms-win-crt-math-l1-1-0.dll\!\_\_setusermatherr, api-ms-win-crt-private-l1-1-0.dll\!\_\_C\_specific\_handler, api-ms-win-crt-private-l1-1-...
- Imports removed: ntoskrnl.exe\!ExAllocatePoolWithTag, ntoskrnl.exe\!ExFreePoolWithTag, ntoskrnl.exe\!IoCreateDevice, ntoskrnl.exe\!IoCreateSymbolicLink, ntoskrnl.exe\!IoDeleteDevice, ntoskrnl.exe\!IoDeleteSymbolicLink, ntoskrnl.exe\!IofCompleteRequest, ntoskrnl.exe\!RtlInitUnicodeString
- Exports added/removed:  / DriverEntry
- Dispatch: IRP\_MJ\_CLOSE removed (reference handler F-c16a1b781c0e)
- Dispatch: IRP\_MJ\_CREATE removed (reference handler F-c16a1b781c0e)
- Dispatch: IRP\_MJ\_DEVICE\_CONTROL removed (reference handler F-94476bb269a6)
- Dispatch: unload routine removed (F-099b2fa1c59a)
- Dispatch: IOCTL 0x83372004 removed (IOCTL code no longer handled)
- Dispatch: IOCTL 0x83372008 removed (IOCTL code no longer handled)
- Dispatch: IOCTL 0x83376000 removed (IOCTL code no longer handled)
- IOCTL codes added/removed:  / 0x83372004, 0x83372008, 0x83376000
- Privileged instruction categories added/removed:  / 

## 12. Component scores

| Component | Value | Formula | Inputs |
|---|---|---|---|
| structural | 1.000 | min(1, (removed + added + 0.5\*changed + 0.25\*uncertain + 0.1\*edge\_changes) / max(n\_ref, n\_sample)) | removed=3 added=45 changed=1 uncertain=0 edge\_changes=33 n\_ref=4 n\_sample=46 |
| capability | 0.312 | min(1, (sum w(added) + 0.5\*sum w(removed)) / 2) | added=\[0.25\] removed=\[0.25, 0.25, 0.25\] |
| interface | 1.000 | 0.4\*(1-J(imports)) + 0.2\*(1-J(dispatch majors)) + 0.1\*(1-J(exports)) + 0.3\*(1-J(IOCTL codes)); J(empty, empty) = 1 | J\_imports=0.0000 J\_dispatch=0.0000 J\_exports=0.0000 J\_ioctl=0.0000 |
| provenance | 0.000 | 0.5 \[ref signed blob, sample none\] + 0.25 \[sample checksum invalid, ref valid\] + 0.25 \[sample W+X section, ref none\] | ref\_signed=false sample\_signed=false ref\_checksum\_ok=true sample\_checksum\_ok=true ref\_wx=false sample\_wx=false |
| security | 0.000 | min(1, sum over added sensitive capabilities of w \* (1 if unexpected for template else 0.5) / 1) | added\_sensitive=\[\] |
| uncertainty | 0.133 | min(1, max(side\_ref, side\_sample) + 0.3\*uncertain\_matches/matched); side = 1 if unsupported, else 0.4\*(1-decoded) + 0.3\*min(1, unresolved\_indirect/functions) + 0.3\*truncated/functions | side\_ref=0.0280 side\_sample=0.1326 uncertain=0 matched=1 |

Composite = 0.35·structural + 0.20·capability + 0.15·interface + 0.10·provenance + 0.20·security = **0.562**.
Thresholds: anomalous composite 0.10, anomalous structural 0.20, security concern 0.25, insufficient uncertainty 0.60. Experimental, uncalibrated scores in \[0, 1\]. They rank review priority; they are not probabilities of maliciousness.

## 13. Uncertainty and limitations

- Uncertainty component: 0.133
- Function correspondences are heuristic; 'uncertain' matches may pair unrelated functions.
- Compiler inlining/outlining appears as added or removed functions even when behaviour is unchanged.
- Capabilities reflect imported routines and decoded instructions; dynamically resolved routines are invisible except via MmGetSystemRoutineAddress usage.
- Scores are uncalibrated heuristics derived from a handful of fixtures.
- An exact structural match does not prove the absence of vulnerabilities in either binary.
