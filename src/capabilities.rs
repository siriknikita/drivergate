//! Capability catalogue: maps imported kernel routines, privileged
//! instructions and well-known object names to coarse capabilities with a
//! sensitivity level. The catalogue is data, versioned with the tool, and
//! intentionally conservative: a capability says what the binary *can reach*,
//! not what it does.

use crate::evidence::BinaryEvidence;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CATALOGUE_VERSION: &str = "drivergate.capabilities/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    Low,
    Medium,
    High,
}

impl Sensitivity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Sensitivity::Low => "low",
            Sensitivity::Medium => "medium",
            Sensitivity::High => "high",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapabilityFinding {
    /// "cap:<name>"
    pub id: String,
    pub sensitivity: Sensitivity,
    pub description: String,
    /// import | instruction | string
    pub sources: Vec<String>,
    /// Evidence identifiers (imp:, ins:, str:) supporting the capability.
    pub evidence: Vec<String>,
}

struct Def {
    id: &'static str,
    sensitivity: Sensitivity,
    description: &'static str,
    imports: &'static [&'static str],
}

use Sensitivity::{High, Low, Medium};

const IMPORT_CAPS: &[Def] = &[
    Def {
        id: "diagnostics_tracing",
        sensitivity: Low,
        description: "Writes diagnostic events and logs (WMI, WPP, ETW)",
        imports: &[
            "IoWMIRegistrationControl",
            "IoWMIWriteEvent",
            "WmiCompleteRequest",
            "WmiSystemControl",
            "WppAutoLogStart",
            "WppAutoLogStop",
            "WppAutoLogTrace",
            "EtwRegister",
            "EtwUnregister",
            "EtwWrite",
            "EtwWriteTransfer",
            "EtwEventEnabled",
            "EtwSetInformation",
        ],
    },
    Def {
        id: "audio_port_class",
        sensitivity: Low,
        description: "Uses the Windows audio port-class library (PortCls) for sound devices",
        imports: &[
            "PcAddAdapterDevice",
            "PcDispatchIrp",
            "PcForwardIrpSynchronous",
            "PcInitializeAdapterDriver",
            "PcNewPort",
            "PcNewMiniport",
            "PcNewRegistryKey",
            "PcRegisterAdapterPnpManagement",
            "PcRegisterAdapterPowerManagement",
            "PcRegisterPhysicalConnection",
            "PcRegisterSubdevice",
            "PcRequestNewPowerState",
            "PcUnregisterAdapterPnpManagement",
            "PcUnregisterAdapterPowerManagement",
            "PcNewResourceList",
            "PcNewServiceGroup",
            "PcCompleteIrp",
            "PcGetTimeInterval",
        ],
    },
    Def {
        id: "device_interface",
        sensitivity: Low,
        description: "Creates or removes device objects and user-visible symbolic links",
        imports: &[
            "IoCreateDevice",
            "IoCreateDeviceSecure",
            "WdmlibIoCreateDeviceSecure",
            "IoCreateSymbolicLink",
            "IoCreateUnprotectedSymbolicLink",
            "IoDeleteDevice",
            "IoDeleteSymbolicLink",
            "IoRegisterDeviceInterface",
            "IoSetDeviceInterfaceState",
        ],
    },
    Def {
        id: "irp_processing",
        sensitivity: Low,
        description: "Completes or forwards I/O request packets",
        imports: &[
            "IoCancelIrp",
            "IoCompleteRequest",
            "IoCallDriver",
            "IoBuildDeviceIoControlRequest",
            "IoBuildSynchronousFsdRequest",
            "IoAllocateIrp",
            "IoFreeIrp",
            "IoStartPacket",
            "IoStartNextPacket",
            "IoSetCompletionRoutineEx",
        ],
    },
    Def {
        id: "device_stack_attach",
        sensitivity: Medium,
        description: "Attaches to or detaches from another driver's device stack (filtering)",
        imports: &[
            "IoAttachDeviceToDeviceStack",
            "IoAttachDeviceToDeviceStackSafe",
            "IoAttachDevice",
            "IoDetachDevice",
            "IoGetAttachedDeviceReference",
            "IoGetDeviceObjectPointer",
        ],
    },
    Def {
        id: "pnp_power",
        sensitivity: Low,
        description: "Plug and Play / power management interaction",
        imports: &[
            "IoOpenDeviceInterfaceRegistryKey",
            "IoSetDeviceInterfacePropertyData",
            "IoGetDevicePropertyData",
            "IoSetDevicePropertyData",
            "PoStartNextPowerIrp",
            "PoCallDriver",
            "PoRequestPowerIrp",
            "PoSetPowerState",
            "IoInvalidateDeviceRelations",
            "IoInvalidateDeviceState",
            "IoReportDetectedDevice",
            "IoOpenDeviceRegistryKey",
            "IoGetDeviceProperty",
        ],
    },
    Def {
        id: "pool_memory",
        sensitivity: Low,
        description: "Allocates or frees kernel pool memory",
        imports: &[
            "ExAllocatePool",
            "ExAllocatePoolWithTag",
            "ExAllocatePoolWithQuotaTag",
            "ExAllocatePool2",
            "ExAllocatePool3",
            "ExAllocatePoolZero",
            "ExFreePool",
            "ExFreePoolWithTag",
            "ExInitializeNPagedLookasideList",
            "ExDeleteNPagedLookasideList",
        ],
    },
    Def {
        id: "synchronization",
        sensitivity: Low,
        description: "Kernel synchronization primitives",
        imports: &[
            "ExInterlockedInsertTailList",
            "ExInterlockedInsertHeadList",
            "ExInterlockedRemoveHeadList",
            "KeInitializeSpinLock",
            "KeAcquireSpinLockRaiseToDpc",
            "KeReleaseSpinLock",
            "KfAcquireSpinLock",
            "KfReleaseSpinLock",
            "KeAcquireSpinLockAtDpcLevel",
            "KeReleaseSpinLockFromDpcLevel",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeClearEvent",
            "KeResetEvent",
            "KeWaitForSingleObject",
            "KeWaitForMultipleObjects",
            "KeInitializeMutex",
            "KeReleaseMutex",
            "ExAcquireFastMutex",
            "ExReleaseFastMutex",
            "ExInitializeResourceLite",
            "ExAcquireResourceExclusiveLite",
            "ExReleaseResourceLite",
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegion",
            "InterlockedIncrement",
            "InterlockedDecrement",
            "InterlockedExchange",
            "InterlockedCompareExchange",
        ],
    },
    Def {
        id: "runtime_support",
        sensitivity: Low,
        description: "Kernel runtime library helpers (strings, memory, time, IRQL)",
        imports: &[
            "KeDelayExecutionThread",
            "KeQueryUnbiasedInterruptTime",
            "KeQueryInterruptTime",
            "RtlAnsiCharToUnicodeChar",
            "RtlStringFromGUID",
            "RtlGUIDFromString",
            "RtlIsNtDdiVersionAvailable",
            "_purecall",
            "RtlQueryFeatureConfiguration",
            "RtlQueryFeatureConfigurationChangeStamp",
            "RtlRegisterFeatureConfigurationChangeNotification",
            "RtlUnregisterFeatureConfigurationChangeNotification",
            "RtlNotifyFeatureUsage",
            "RtlRecordFeatureUsage",
            "RtlRegisterFeatureUsageProvider",
            "RtlUnregisterFeatureUsageProvider",
            "RtlArmFeatureUsageProviderFlushNotification",
            "RtlInitUnicodeString",
            "RtlInitAnsiString",
            "RtlCopyUnicodeString",
            "RtlAppendUnicodeToString",
            "RtlAppendUnicodeStringToString",
            "RtlCompareUnicodeString",
            "RtlEqualUnicodeString",
            "RtlUnicodeStringToAnsiString",
            "RtlAnsiStringToUnicodeString",
            "RtlFreeUnicodeString",
            "RtlFreeAnsiString",
            "RtlCompareMemory",
            "RtlCopyMemory",
            "RtlZeroMemory",
            "RtlFillMemory",
            "RtlMoveMemory",
            "memcpy",
            "memset",
            "memmove",
            "memcmp",
            "strlen",
            "wcslen",
            "_vsnprintf",
            "_snwprintf",
            "sprintf",
            "swprintf",
            "RtlIntegerToUnicodeString",
            "RtlUnicodeStringToInteger",
            "RtlGetVersion",
            "KeQuerySystemTime",
            "KeQuerySystemTimePrecise",
            "KeQueryPerformanceCounter",
            "KeQueryTimeIncrement",
            "KeGetCurrentIrql",
            "KeRaiseIrqlToDpcLevel",
            "KfRaiseIrql",
            "KfLowerIrql",
            "KeLowerIrql",
            "KeGetCurrentThread",
            "PsGetCurrentProcessId",
            "PsGetCurrentThreadId",
            "__C_specific_handler",
            "__chkstk",
            "_alloca_probe",
        ],
    },
    Def {
        id: "debug_output",
        sensitivity: Low,
        description: "Kernel debug output",
        imports: &["DbgPrint", "DbgPrintEx", "vDbgPrintEx", "DbgBreakPoint"],
    },
    Def {
        id: "registry_read",
        sensitivity: Low,
        description: "Reads registry keys or values",
        imports: &[
            "ZwOpenKey",
            "ZwOpenKeyEx",
            "ZwQueryValueKey",
            "ZwEnumerateKey",
            "ZwEnumerateValueKey",
            "ZwQueryKey",
            "RtlQueryRegistryValues",
            "RtlQueryRegistryValuesEx",
            "RtlCheckRegistryKey",
            "IoOpenDriverRegistryKey",
        ],
    },
    Def {
        id: "registry_write",
        sensitivity: Medium,
        description: "Creates, modifies or deletes registry keys or values",
        imports: &[
            "ZwCreateKey",
            "ZwSetValueKey",
            "ZwDeleteKey",
            "ZwDeleteValueKey",
            "RtlWriteRegistryValue",
            "RtlDeleteRegistryValue",
            "ZwFlushKey",
            "ZwRenameKey",
            "ZwSaveKey",
            "ZwRestoreKey",
        ],
    },
    Def {
        id: "file_system_access",
        sensitivity: Medium,
        description: "Opens, reads, writes or deletes files from kernel mode",
        imports: &[
            "ZwCreateFile",
            "ZwOpenFile",
            "ZwReadFile",
            "ZwWriteFile",
            "ZwDeleteFile",
            "ZwSetInformationFile",
            "ZwQueryInformationFile",
            "ZwQueryDirectoryFile",
            "IoCreateFile",
            "IoCreateFileEx",
            "IoCreateFileSpecifyDeviceObjectHint",
            "FltCreateFile",
            "FltReadFile",
            "FltWriteFile",
        ],
    },
    Def {
        id: "physical_memory_access",
        sensitivity: High,
        description: "Maps or translates physical memory / I/O space into virtual address space",
        imports: &[
            "MmMapIoSpace",
            "MmMapIoSpaceEx",
            "MmUnmapIoSpace",
            "MmGetPhysicalAddress",
            "MmGetVirtualForPhysical",
            "MmAllocateContiguousMemory",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmAllocateContiguousNodeMemory",
            "MmCopyMemory",
            "MmMapMemoryDumpMdl",
            "MmGetPhysicalMemoryRanges",
            "HalTranslateBusAddress",
            "ZwMapViewOfSection",
            "ZwOpenSection",
            "MmMapViewInSystemSpace",
        ],
    },
    Def {
        id: "mdl_memory_mapping",
        sensitivity: Medium,
        description: "Builds or maps memory descriptor lists (can expose memory across privilege boundaries)",
        imports: &[
            "IoAllocateMdl",
            "IoFreeMdl",
            "MmProbeAndLockPages",
            "MmUnlockPages",
            "MmBuildMdlForNonPagedPool",
            "MmMapLockedPages",
            "MmMapLockedPagesSpecifyCache",
            "MmUnmapLockedPages",
            "MmProtectMdlSystemAddress",
            "MmAllocatePagesForMdl",
            "MmAllocatePagesForMdlEx",
        ],
    },
    Def {
        id: "cross_process_memory",
        sensitivity: High,
        description: "Accesses or changes other processes' address spaces",
        imports: &[
            "MmCopyVirtualMemory",
            "KeStackAttachProcess",
            "KeUnstackDetachProcess",
            "KeAttachProcess",
            "KeDetachProcess",
            "ZwAllocateVirtualMemory",
            "ZwFreeVirtualMemory",
            "ZwProtectVirtualMemory",
            "ZwReadVirtualMemory",
            "ZwWriteVirtualMemory",
            "PsGetProcessPeb",
            "PsGetProcessWow64Process",
            "MmSecureVirtualMemory",
        ],
    },
    Def {
        id: "process_thread_control",
        sensitivity: High,
        description: "Opens, terminates or manipulates processes and threads",
        imports: &[
            "ZwTerminateProcess",
            "ZwOpenProcess",
            "ZwOpenThread",
            "PsLookupProcessByProcessId",
            "PsLookupThreadByThreadId",
            "ObOpenObjectByPointer",
            "ZwSuspendProcess",
            "ZwResumeProcess",
            "PsSuspendProcess",
            "PsResumeProcess",
            "ZwSetInformationProcess",
            "ZwSetInformationThread",
            "PsGetProcessImageFileName",
            "ZwQueryInformationProcess",
        ],
    },
    Def {
        id: "apc_injection",
        sensitivity: High,
        description: "Queues asynchronous procedure calls (APC) to threads",
        imports: &["KeInitializeApc", "KeInsertQueueApc", "KeTestAlertThread"],
    },
    Def {
        id: "kernel_threads_and_deferred_work",
        sensitivity: Medium,
        description: "Creates kernel threads, work items, DPCs or timers",
        imports: &[
            "KeRemoveQueueDpc",
            "KeFlushQueuedDpcs",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "IoAllocateWorkItem",
            "IoQueueWorkItem",
            "IoFreeWorkItem",
            "ExQueueWorkItem",
            "KeInitializeDpc",
            "KeInsertQueueDpc",
            "KeSetTimer",
            "KeSetTimerEx",
            "KeInitializeTimer",
            "KeInitializeTimerEx",
            "KeCancelTimer",
        ],
    },
    Def {
        id: "process_monitor_callbacks",
        sensitivity: Medium,
        description: "Registers system-wide process, thread, image-load, object or registry callbacks",
        imports: &[
            "PsSetCreateProcessNotifyRoutine",
            "PsSetCreateProcessNotifyRoutineEx",
            "PsSetCreateProcessNotifyRoutineEx2",
            "PsSetCreateThreadNotifyRoutine",
            "PsSetCreateThreadNotifyRoutineEx",
            "PsRemoveCreateThreadNotifyRoutine",
            "PsSetLoadImageNotifyRoutine",
            "PsSetLoadImageNotifyRoutineEx",
            "PsRemoveLoadImageNotifyRoutine",
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "CmRegisterCallback",
            "CmRegisterCallbackEx",
            "CmUnRegisterCallback",
            "ExRegisterCallback",
            "KeRegisterBugCheckCallback",
            "KeRegisterNmiCallback",
        ],
    },
    Def {
        id: "token_privilege",
        sensitivity: High,
        description: "Accesses or modifies security tokens and privileges",
        imports: &[
            "PsReferencePrimaryToken",
            "PsReferenceImpersonationToken",
            "ZwOpenProcessToken",
            "ZwOpenProcessTokenEx",
            "ZwOpenThreadToken",
            "ZwAdjustPrivilegesToken",
            "SeQueryInformationToken",
            "ZwDuplicateToken",
            "PsImpersonateClient",
            "SeTokenIsAdmin",
        ],
    },
    Def {
        id: "driver_loading",
        sensitivity: High,
        description: "Loads or unloads other drivers / kernel images, or changes global system state",
        imports: &[
            "ZwLoadDriver",
            "ZwUnloadDriver",
            "IoCreateDriver",
            "MmLoadSystemImage",
            "ZwSetSystemInformation",
        ],
    },
    Def {
        id: "system_information_query",
        sensitivity: Medium,
        description: "Queries global system information (e.g. loaded module lists)",
        imports: &[
            "ZwQuerySystemInformation",
            "ZwQuerySystemInformationEx",
            "AuxKlibQueryModuleInformation",
            "RtlQueryModuleInformation",
        ],
    },
    Def {
        id: "dynamic_routine_resolution",
        sensitivity: Medium,
        description: "Resolves kernel routines at run time (hides imports from static analysis)",
        imports: &[
            "MmGetSystemRoutineAddress",
            "FltGetRoutineAddress",
            "RtlFindExportedRoutineByName",
        ],
    },
    Def {
        id: "object_manager",
        sensitivity: Low,
        description: "References kernel objects by handle, pointer or name",
        imports: &[
            "ObReferenceObjectByHandle",
            "ObReferenceObjectByHandleWithTag",
            "ObDereferenceObject",
            "ObDereferenceObjectWithTag",
            "ObReferenceObject",
            "ObReferenceObjectByPointer",
            "ZwClose",
            "ObReferenceObjectByName",
            "ObQueryNameString",
            "ZwDuplicateObject",
            "ZwOpenDirectoryObject",
            "ZwOpenSymbolicLinkObject",
            "ZwQuerySymbolicLinkObject",
        ],
    },
    Def {
        id: "hardware_port_io",
        sensitivity: High,
        description: "Accesses hardware I/O ports or device registers through HAL routines",
        imports: &[
            "READ_PORT_UCHAR",
            "READ_PORT_USHORT",
            "READ_PORT_ULONG",
            "WRITE_PORT_UCHAR",
            "WRITE_PORT_USHORT",
            "WRITE_PORT_ULONG",
            "READ_PORT_BUFFER_UCHAR",
            "WRITE_PORT_BUFFER_UCHAR",
            "READ_REGISTER_UCHAR",
            "READ_REGISTER_ULONG",
            "WRITE_REGISTER_UCHAR",
            "WRITE_REGISTER_ULONG",
        ],
    },
    Def {
        id: "bus_configuration_access",
        sensitivity: High,
        description: "Reads or writes bus (e.g. PCI) configuration space",
        imports: &[
            "HalGetBusData",
            "HalGetBusDataByOffset",
            "HalSetBusData",
            "HalSetBusDataByOffset",
        ],
    },
    Def {
        id: "network_stack",
        sensitivity: Medium,
        description: "Uses kernel networking interfaces (NDIS / WSK / WFP)",
        imports: &[
            "NdisRegisterProtocolDriver",
            "NdisFRegisterFilterDriver",
            "NdisMRegisterMiniportDriver",
            "NdisAllocateNetBufferListPool",
            "WskRegister",
            "WskCaptureProviderNPI",
            "FwpsCalloutRegister0",
            "FwpsCalloutRegister1",
            "FwpsCalloutRegister2",
            "FwpmEngineOpen0",
            "FwpmFilterAdd0",
            "FwpmCalloutAdd0",
        ],
    },
    Def {
        id: "filesystem_minifilter",
        sensitivity: Medium,
        description: "Registers a file-system minifilter",
        imports: &[
            "FltRegisterFilter",
            "FltStartFiltering",
            "FltUnregisterFilter",
            "FltCreateCommunicationPort",
        ],
    },
    Def {
        id: "kmdf_framework",
        sensitivity: Low,
        description: "Binds to the Kernel-Mode Driver Framework (KMDF)",
        imports: &["WdfVersionBind", "WdfVersionUnbind", "WdfVersionBindClass"],
    },
    Def {
        id: "system_crash",
        sensitivity: Medium,
        description: "Can deliberately stop the system (bug check)",
        imports: &["KeBugCheck", "KeBugCheckEx"],
    },
    Def {
        id: "security_descriptor",
        sensitivity: Low,
        description: "Builds or checks security descriptors and access rights",
        imports: &[
            "RtlCreateSecurityDescriptor",
            "RtlSetDaclSecurityDescriptor",
            "SeAccessCheck",
            "SeSinglePrivilegeCheck",
            "IoCheckShareAccess",
            "RtlLengthSid",
            "SeCaptureSubjectContext",
            "SeReleaseSubjectContext",
            "IoValidateDeviceIoControlAccess",
        ],
    },
];

/// Capabilities implied by privileged instruction categories (see disasm::sensitive_category).
const INSTRUCTION_CAPS: &[(&str, Sensitivity, &str)] = &[
    (
        "msr_access",
        High,
        "Reads or writes model-specific registers (rdmsr/wrmsr)",
    ),
    (
        "port_io",
        High,
        "Executes x86 port I/O instructions (in/out)",
    ),
    (
        "control_register_access",
        High,
        "Reads or writes control registers (CR0/CR3/CR4/...)",
    ),
    (
        "debug_register_access",
        High,
        "Reads or writes debug registers (DR0-DR7)",
    ),
    (
        "descriptor_table_access",
        High,
        "Loads or stores descriptor-table registers (GDT/IDT/LDT/TR)",
    ),
    (
        "interrupt_flag_control",
        Medium,
        "Disables or enables maskable interrupts (cli/sti)",
    ),
    ("cache_tlb_control", Medium, "Flushes caches or TLB entries"),
    (
        "privileged_transition",
        High,
        "Executes privilege-transition instructions (swapgs/sysret)",
    ),
    (
        "syscall_instruction",
        High,
        "Executes system-call instructions from a kernel image",
    ),
    (
        "virtualization_instructions",
        High,
        "Executes hardware virtualization (VMX) instructions",
    ),
    ("halt", Medium, "Halts the processor"),
    (
        "xcr_write",
        High,
        "Writes extended control registers (xsetbv)",
    ),
    (
        "performance_counter_access",
        Low,
        "Reads performance counters (rdpmc)",
    ),
];

/// Object names whose presence in strings is security relevant.
const STRING_CAPS: &[(&str, &str, Sensitivity)] =
    &[("\\device\\physicalmemory", "physical_memory_access", High)];

pub fn capability_description(id: &str) -> String {
    let bare = id.strip_prefix("cap:").unwrap_or(id);
    IMPORT_CAPS
        .iter()
        .find(|d| d.id == bare)
        .map(|d| d.description.to_string())
        .or_else(|| {
            INSTRUCTION_CAPS
                .iter()
                .find(|(n, _, _)| *n == bare)
                .map(|(_, _, d)| d.to_string())
        })
        .unwrap_or_else(|| match bare {
            "uncategorized_imports" => "Imports not covered by the capability catalogue".into(),
            _ => "Unknown capability".into(),
        })
}

/// Normalises routine names so Nt/Zw and Iof/Io, Obf/Ob variants map together.
pub fn normalize_routine(name: &str) -> String {
    let b = name.as_bytes();
    if b.len() > 3 && name.starts_with("Nt") && b[2].is_ascii_uppercase() {
        return format!("Zw{}", &name[2..]);
    }
    if b.len() > 4
        && (name.starts_with("Iof") || name.starts_with("Obf"))
        && b[3].is_ascii_uppercase()
    {
        return format!("{}{}", &name[..2], &name[3..]);
    }
    name.to_string()
}

fn lookup_import(name: &str) -> Option<&'static Def> {
    let n = normalize_routine(name);
    IMPORT_CAPS.iter().find(|d| d.imports.contains(&n.as_str()))
}

/// Derives capabilities from Layer A evidence. Deterministic, sorted by id.
pub fn derive(ev: &BinaryEvidence) -> Vec<CapabilityFinding> {
    let mut caps: BTreeMap<String, CapabilityFinding> = BTreeMap::new();
    let mut add = |id: &str, sens: Sensitivity, desc: &str, source: &str, evidence: String| {
        let entry = caps
            .entry(format!("cap:{id}"))
            .or_insert_with(|| CapabilityFinding {
                id: format!("cap:{id}"),
                sensitivity: sens,
                description: desc.to_string(),
                sources: Vec::new(),
                evidence: Vec::new(),
            });
        if !entry.sources.iter().any(|s| s == source) {
            entry.sources.push(source.to_string());
        }
        if !entry.evidence.contains(&evidence) {
            entry.evidence.push(evidence);
        }
    };
    for imp in &ev.imports {
        match imp.name.as_deref().and_then(lookup_import) {
            Some(d) => add(d.id, d.sensitivity, d.description, "import", imp.id.clone()),
            None => add(
                "uncategorized_imports",
                Low,
                "Imports not covered by the capability catalogue",
                "import",
                imp.id.clone(),
            ),
        }
    }
    for f in &ev.functions {
        for s in &f.sensitive_instructions {
            if let Some((id, sens, desc)) =
                INSTRUCTION_CAPS.iter().find(|(n, _, _)| *n == s.category)
            {
                add(id, *sens, desc, "instruction", s.id.clone());
            }
        }
    }
    for s in &ev.strings.retained {
        let lower = s.value.to_ascii_lowercase();
        for (needle, cap, sens) in STRING_CAPS {
            if lower.contains(needle) {
                add(
                    cap,
                    *sens,
                    &capability_description(cap),
                    "string",
                    s.id.clone(),
                );
            }
        }
    }
    let mut out: Vec<CapabilityFinding> = caps.into_values().collect();
    for c in &mut out {
        c.sources.sort();
        c.evidence.sort();
    }
    out
}

pub fn is_noreturn(name: &str) -> bool {
    matches!(
        name,
        "KeBugCheckEx" | "KeBugCheck" | "ExRaiseStatus" | "RtlRaiseStatus"
    )
}

pub fn import_has_capability(name: &str, cap: &str) -> bool {
    lookup_import(name).is_some_and(|d| d.id == cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_variants() {
        assert_eq!(normalize_routine("NtOpenProcess"), "ZwOpenProcess");
        assert_eq!(normalize_routine("IofCompleteRequest"), "IoCompleteRequest");
        assert_eq!(
            normalize_routine("ObfDereferenceObject"),
            "ObDereferenceObject"
        );
        assert_eq!(normalize_routine("Ntfoo"), "Ntfoo");
    }

    #[test]
    fn lookups() {
        assert_eq!(
            lookup_import("MmMapIoSpace").map(|d| d.id),
            Some("physical_memory_access")
        );
        assert_eq!(
            lookup_import("IofCompleteRequest").map(|d| d.id),
            Some("irp_processing")
        );
        assert!(lookup_import("SomethingUnknown").is_none());
    }

    #[test]
    fn no_duplicate_import_entries_across_capabilities() {
        let mut seen = std::collections::BTreeSet::new();
        for d in IMPORT_CAPS {
            for i in d.imports {
                assert!(seen.insert(*i), "duplicate catalogue entry {i}");
            }
        }
    }
}
