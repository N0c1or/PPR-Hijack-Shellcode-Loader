//! 系统调用声明与 x64 结构体定义

use std::ffi::c_void;
use std::mem::size_of;

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

pub const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_IMAGE: u32 = 0x0100_0000;
pub const MEM_MAPPED: u32 = 0x0004_0000;
pub const MEM_PRIVATE: u32 = 0x0002_0000;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;

pub const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const THREAD_RIGHTS: u32 =
    0x0002 | 0x0008 | 0x0010 | 0x0040; // SUSPEND_RESUME | GET/SET_CONTEXT | QUERY_INFORMATION

pub const CONTEXT_AMD64: u32 = 0x0010_0000;
pub const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x0001;
pub const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x0002;
pub const CONTEXT_DEBUG_REGISTERS: u32 = CONTEXT_AMD64 | 0x0010;

pub const WM_NULL: u32 = 0x0000;

// 父进程伪造
pub const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
pub const PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: usize = 0x0002_0000;
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;

// 打开被伪造父进程所需的最小权限：
// PROCESS_CREATE_PROCESS(0x80) 用于设置父进程属性，
// PROCESS_QUERY_INFORMATION(0x400) 用于查询其完整性级别。
pub const PARENT_RIGHTS: u32 = 0x0080 | 0x0400;

// 令牌完整性级别查询
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_INTEGRITY_LEVEL: u32 = 25;
pub const STARTUPINFOEXW_SIZE: usize = 112;
pub const STARTUPINFO_SIZE: usize = 104;
pub const STARTUPINFOEXW_ATTRIBUTE_OFFSET: usize = 104;

// 内存分配类型
// ---------------------------------------------------------------------------
// 结构体（x64 布局）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub struct Context64 {
    pub p1_home: u64,
    pub p2_home: u64,
    pub p3_home: u64,
    pub p4_home: u64,
    pub p5_home: u64,
    pub p6_home: u64,
    pub context_flags: u32,
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub e_flags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub float_save: [u8; 512],
    pub vector_register: [u8; 416],
    pub vector_control: u64,
    pub debug_control: u64,
    pub last_branch_to_rip: u64,
    pub last_branch_from_rip: u64,
    pub last_exception_to_rip: u64,
    pub last_exception_from_rip: u64,
}

#[repr(C)]
pub struct MemoryBasicInformation {
    pub base_address: *mut c_void,
    pub allocation_base: *mut c_void,
    pub allocation_protect: u32,
    pub partition_id: u16,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub _type: u32,
}

#[repr(C)]
pub struct SystemInfo {
    pub processor_architecture: u16,
    pub reserved: u16,
    pub page_size: u32,
    pub minimum_application_address: *mut c_void,
    pub maximum_application_address: *mut c_void,
    pub active_processor_mask: usize,
    pub number_of_processors: u32,
    pub processor_type: u32,
    pub allocation_granularity: u32,
    pub processor_level: u16,
    pub processor_revision: u16,
}

#[repr(C)]
pub struct ThreadEntry32 {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_thread_id: u32,
    pub th32_owner_process_id: u32,
    pub tp_base_pri: i32,
    pub tp_delta_pri: i32,
    pub dw_flags: u32,
}

#[repr(C)]
pub struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[repr(C)]
pub struct ProcessInformation {
    pub h_process: *mut c_void,
    pub h_thread: *mut c_void,
    pub dw_process_id: u32,
    pub dw_thread_id: u32,
}

#[repr(C)]
pub struct MemoryStatusEx {
    pub length: u32,
    pub memory_load: u32,
    pub total_phys: u64,
    pub avail_phys: u64,
    pub total_page_file: u64,
    pub avail_page_file: u64,
    pub total_virtual: u64,
    pub avail_virtual: u64,
    pub avail_extended_virtual: u64,
}

const _: () = assert!(size_of::<Context64>() == 1232);
const _: () = assert!(size_of::<MemoryBasicInformation>() == 48);
const _: () = assert!(size_of::<SystemInfo>() == 48);
const _: () = assert!(size_of::<ThreadEntry32>() == 28);
const _: () = assert!(size_of::<ProcessEntry32W>() == 568);
const _: () = assert!(size_of::<MemoryStatusEx>() == 64);

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    pub fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    pub fn OpenThread(dw_desired_access: u32, b_inherit_handle: i32, dw_thread_id: u32) -> *mut c_void;
    pub fn CloseHandle(h_object: *mut c_void) -> i32;
    pub fn GetSystemInfo(lp_system_info: *mut SystemInfo);
    pub fn VirtualQueryEx(
        h_process: *mut c_void,
        lp_address: *const c_void,
        lp_buffer: *mut MemoryBasicInformation,
        dw_length: usize,
    ) -> usize;
    pub fn ReadProcessMemory(
        h_process: *mut c_void,
        lp_base_address: *const c_void,
        lp_buffer: *mut c_void,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> i32;
    pub fn WriteProcessMemory(
        h_process: *mut c_void,
        lp_base_address: *mut c_void,
        lp_buffer: *const c_void,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> i32;
    pub fn VirtualAlloc(
        lp_address: *const c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    pub fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
    pub fn Thread32First(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
    pub fn Thread32Next(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
    pub fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    pub fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    pub fn SuspendThread(h_thread: *mut c_void) -> u32;
    pub fn ResumeThread(h_thread: *mut c_void) -> u32;
    pub fn GetThreadContext(h_thread: *mut c_void, lp_context: *mut c_void) -> i32;
    pub fn SetThreadContext(h_thread: *mut c_void, lp_context: *const c_void) -> i32;
    pub fn GetThreadId(h_thread: *mut c_void) -> u32;
    pub fn GetCurrentThreadId() -> u32;
    pub fn GetCurrentThread() -> *mut c_void;
    pub fn GetProcessTimes(
        h_process: *mut c_void,
        lp_creation_time: *mut u64,
        lp_exit_time: *mut u64,
        lp_kernel_time: *mut u64,
        lp_user_time: *mut u64,
    ) -> i32;
    pub fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
    pub fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    pub fn VirtualProtect(
        lp_address: *const c_void,
        dw_size: usize,
        fl_new_protect: u32,
        lpfl_old_protect: *mut u32,
    ) -> i32;
    pub fn FlushInstructionCache(h_process: *mut c_void, lp_base_address: *const c_void, dw_size: usize) -> i32;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    pub fn CheckRemoteDebuggerPresent(h_process: *mut c_void, pb_debugger_present: *mut i32) -> i32;
    pub fn GetTickCount64() -> u64;
    pub fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    pub fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *mut c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    pub fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    pub fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut c_void,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn RtlFillMemory(destination: *mut c_void, length: usize, fill: u8);
    pub fn NtQueryInformationProcess(
        process_handle: *mut c_void,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    // section 映射
    pub fn NtCreateSection(
        section_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut c_void,
        maximum_size: *mut i64,
        page_protection: u32,
        allocation_attributes: u32,
        file_handle: *mut c_void,
    ) -> i32;
    pub fn NtMapViewOfSection(
        section_handle: *mut c_void,
        process_handle: *mut c_void,
        base_address: *mut *mut c_void,
        zero_bits: usize,
        commit_size: usize,
        section_offset: *mut i64,
        view_size: *mut usize,
        inherit_disposition: u32,
        allocation_type: u32,
        win32_protect: u32,
    ) -> i32;
    pub fn NtUnmapViewOfSection(process_handle: *mut c_void, base_address: *mut c_void) -> i32;
    pub fn NtClose(handle: *mut c_void) -> i32;
}

// section 常量
pub const SECTION_ALL_ACCESS: u32 = 0x000F_0000;
pub const SECTION_MAP_READ: u32 = 0x0004;
pub const SECTION_MAP_WRITE: u32 = 0x0002;
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;
pub const SECTION_EXTEND_SIZE: u32 = 0x0010;
pub const SEC_COMMIT: u32 = 0x0800_0000;
pub const SEC_IMAGE_NO_EXECUTE: u32 = 0x2100_0000;
pub const PAGE_READWRITE_NT: u32 = 0x04;
pub const PAGE_EXECUTE_READWRITE_NT: u32 = 0x40;
pub const PAGE_EXECUTE_READ_NT: u32 = 0x20;
pub const VIEW_UNMAP_EXISTING: u32 = 2;

#[link(name = "user32")]
extern "system" {
    pub fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn AddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*mut ExceptionPointers) -> i32,
    ) -> *mut c_void;
    pub fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
    pub fn GetCurrentProcess() -> *mut c_void;
}

// 硬件断点
pub const CONTEXT_DEBUG_REGISTERS_AMD64: u32 = CONTEXT_AMD64 | 0x0010;
pub const EXCEPTION_SINGLE_STEP: u32 = 0x8000_0004;
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;

#[repr(C)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: *mut ExceptionRecord,
    pub address: *mut c_void,
    pub number_parameters: u32,
    pub information: [usize; 15],
}

#[repr(C)]
pub struct ExceptionPointers {
    pub exception_record: *mut ExceptionRecord,
    pub context_record: *mut c_void,
}

#[link(name = "advapi32")]
extern "system" {
    pub fn GetUserNameW(lp_buffer: *mut u16, pcb_buffer: *mut u32) -> i32;
}
