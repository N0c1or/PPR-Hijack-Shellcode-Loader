//! 动态解析 API：遍历 PEB 的模块链表 + 解析导出表，按 hash 匹配名字，
//! 运行时不出现 API 名字符串。

use crate::config;
use std::ffi::c_void;

// ---------------------------------------------------------------------------
// PEB 相关结构（x64）
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ListEntry {
    flink: *mut ListEntry,
    blink: *mut ListEntry,
}

#[repr(C)]
struct PebLdrData {
    length: u32,
    initialized: u8,
    _pad: [u8; 3],
    ss_handle: *mut c_void,
    in_load_order: ListEntry,
    in_memory_order: ListEntry,
    in_init_order: ListEntry,
}

#[repr(C)]
struct LdrDataTableEntry {
    in_load_order: ListEntry,
    in_memory_order: ListEntry,
    in_init_order: ListEntry,
    dll_base: *mut u8,
    entry_point: *mut c_void,
    size_of_image: u32,
    _pad: u32,
    full_dll_name: UnicodeString,
    base_dll_name: UnicodeString,
}

#[repr(C)]
struct Peb {
    inherited_address_space: u8,
    read_image_file_exec_options: u8,
    being_debugged: u8,
    _pad0: u8,
    _pad1: [u8; 4],
    mutant: *mut c_void,
    image_base: *mut c_void,
    ldr: *mut PebLdrData,
}

#[repr(C)]
struct ImageDosHeader {
    e_magic: u16,
    _pad: [u16; 29],
    e_lfanew: i32,
}

#[repr(C)]
struct ImageExportDirectory {
    characteristics: u32,
    time_date_stamp: u32,
    major_version: u16,
    minor_version: u16,
    name: u32,
    base: u32,
    number_of_functions: u32,
    number_of_names: u32,
    address_of_functions: u32,
    address_of_names: u32,
    address_of_name_ordinals: u32,
}

/// `mov rax, gs:[0x60]`
fn peb() -> *const Peb {
    let value: *const Peb;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) value,
            options(nostack, nomem, preserves_flags)
        );
    }
    value
}

// ---------------------------------------------------------------------------
// hash
// ---------------------------------------------------------------------------

/// FNV-1a 的 basis / prime（与 ror13 的 `ror+add` 形态完全不同）
const HASH_BASIS: u32 = 0x811C_9DC5;
const HASH_PRIME: u32 = 0x0100_0193;

/// 模块名 hash（运行时，输入 UTF-16 的 DLL 名）：大写化后逐字节 FNV-1a。
pub fn hash_module(name: &str) -> u32 {
    let name = name.trim_end_matches('\0');
    let mut hash = HASH_BASIS ^ config::HASH_SALT;
    for unit in name.encode_utf16().chain(std::iter::once(0)) {
        for byte in unit.to_le_bytes() {
            let byte = if byte.is_ascii_lowercase() {
                byte - 0x20
            } else {
                byte
            };
            hash ^= byte as u32;
            hash = hash.wrapping_mul(HASH_PRIME);
        }
    }
    hash
}

/// 函数名 hash（运行时）：区分大小写
pub fn hash_function(name: &[u8]) -> u32 {
    let mut hash = HASH_BASIS ^ config::HASH_SALT;
    for &byte in name {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(HASH_PRIME);
    }
    hash
}

/// 编译期：ASCII 模块名哈希。与运行时 `hash_module` 对 UTF-16LE 逐字节
/// 处理的结果一致（ASCII 字符在 UTF-16LE 里就是 `低字节, 0`），末尾补
/// UTF-16 的 NUL 终止符（两个 0 字节）。
pub const fn hash_module_bytes(name: &[u8], salt: u32) -> u32 {
    let mut hash = HASH_BASIS ^ salt;
    let mut i = 0;
    while i < name.len() {
        let mut b = name[i];
        if b >= b'a' && b <= b'z' {
            b -= 0x20;
        }
        hash ^= b as u32;
        hash = hash.wrapping_mul(HASH_PRIME);
        // UTF-16 高字节 0
        hash = hash.wrapping_mul(HASH_PRIME);
        i += 1;
    }
    // 末尾 NUL 单元（两个 0 字节）
    hash = hash.wrapping_mul(HASH_PRIME);
    hash = hash.wrapping_mul(HASH_PRIME);
    hash
}

/// 编译期：ASCII 函数名哈希（区分大小写）
pub const fn hash_function_bytes(name: &[u8], salt: u32) -> u32 {
    let mut hash = HASH_BASIS ^ salt;
    let mut i = 0;
    while i < name.len() {
        hash ^= name[i] as u32;
        hash = hash.wrapping_mul(HASH_PRIME);
        i += 1;
    }
    hash
}

// ---------------------------------------------------------------------------
// 解析
// ---------------------------------------------------------------------------

fn module_base(module_hash: u32) -> Option<*mut u8> {
    unsafe {
        let peb = peb();
        if peb.is_null() || (*peb).ldr.is_null() {
            return None;
        }
        let head = &(*peb).ldr.as_ref()?.in_load_order as *const ListEntry as *mut ListEntry;
        let mut entry = (*head).flink;

        while entry != head {
            // LDR_DATA_TABLE_ENTRY 的第一个字段就是 in_load_order，可直接转换
            let table = entry as *const LdrDataTableEntry;
            let name = (*table).base_dll_name;
            if !name.buffer.is_null() && name.length > 0 {                let units = name.length as usize / 2;
                let slice = std::slice::from_raw_parts(name.buffer, units);
                let mut hash = HASH_BASIS ^ config::HASH_SALT;
                for &unit in slice.iter().chain(std::iter::once(&0u16)) {
                    for byte in unit.to_le_bytes() {
                        let byte = if byte.is_ascii_lowercase() {
                            byte - 0x20
                        } else {
                            byte
                        };
                        hash ^= byte as u32;
                        hash = hash.wrapping_mul(HASH_PRIME);
                    }
                }
                if hash == module_hash {
                    return Some((*table).dll_base);
                }
            }
            entry = (*entry).flink;
        }
        let _ = std::mem::size_of::<ImageDosHeader>();
        None
    }
}

/// 按 hash 在模块导出表里找函数地址
/// 导出目录本身的字节范围（用于判定转发导出）。
/// 取一个足够大的保守值：导出目录含 Name / AddressOfNames /
/// AddressOfNameOrdinals / AddressOfFunctions 四个数组以及转发器字符串。
const DATA_DIRECTORY_SIZE: usize = 0x10000;

pub fn resolve(module_hash: u32, function_hash: u32) -> Option<usize> {
    let base = module_base(module_hash)?;
    unsafe {
        let dos = base as *const ImageDosHeader;
        if (*dos).e_magic != 0x5A4D {
            return None;
        }
        let nt = base.add((*dos).e_lfanew as usize);
        // PE64 的 OptionalHeader 结构：
        //   Magic(2) @0x00 ... NumberOfRvaAndSizes(4) @0x6C
        //   DataDirectory[0] @0x70   ← 导出表
        // 注意不是 0x88：0x88 是 DataDirectory[3]（Security/Certificate），
        // 之前误用 0x88 会把 Security 目录当成导出表解析，取到的函数地址全是错的。
        // 这里先校验 PE32+ magic，确保偏移正确。
        let magic = *(nt.add(0x18) as *const u16);
        if magic != 0x20B {
            return None;
        }
        let export_rva = *(nt.add(0x18).add(0x70) as *const u32);
        if export_rva == 0 {
            return None;
        }
        let export = base.add(export_rva as usize) as *const ImageExportDirectory;

        let names = base.add((*export).address_of_names as usize) as *const u32;
        let ordinals =
            base.add((*export).address_of_name_ordinals as usize) as *const u16;
        let functions =
            base.add((*export).address_of_functions as usize) as *const u32;

        for i in 0..(*export).number_of_names as usize {
            let name = base.add(*names.add(i) as usize);
            let mut hash = HASH_BASIS ^ config::HASH_SALT;
            let mut p = name;
            loop {
                let byte = *p;
                if byte == 0 {
                    break;
                }
                hash ^= byte as u32;
                hash = hash.wrapping_mul(HASH_PRIME);
                p = p.add(1);
            }
            if hash == function_hash {
                let ordinal = *ordinals.add(i) as usize;
                let rva = *functions.add(ordinal) as usize;

                // 转发导出（forwarder）：按 PE 规范，AddressOfFunctions 里的 RVA
                // 如果**落在导出目录自身范围内**，该位置是 "DLL.FuncName" 字符串而非代码。
                // 直接把它当函数地址返回，调用时必然崩溃。
                let export_start = export_rva as usize;
                let export_end = export_start + DATA_DIRECTORY_SIZE;
                if rva >= export_start && rva < export_end {
                    let forwarder = base.add(rva);
                    let mut len = 0;
                    while *forwarder.add(len) != 0 && len < 256 {
                        len += 1;
                    }
                    let text = std::slice::from_raw_parts(forwarder, len);
                    if let Some(dot) = text.iter().position(|&c| c == b'.') {
                        let dll = std::str::from_utf8(&text[..dot]).ok()?;
                        let func = std::str::from_utf8(&text[dot + 1..]).ok()?;
                        let mut dll_name = dll.to_string();
                        if !dll_name.to_lowercase().ends_with(".dll") {
                            dll_name.push_str(".dll");
                        }
                        return resolve(hash_module(&dll_name), hash_function(func.as_bytes()));
                    }
                }

                return Some(base as usize + rva);
            }
        }
    }
    None
}

/// 便捷包装：module / function 都是明文字面量，运行时只存在 hash
pub fn api(module: &str, function: &str) -> Option<usize> {
    resolve(hash_module(module), hash_function(function.as_bytes()))
}

/// 当前进程 PEB.BeingDebugged
pub fn being_debugged() -> bool {
    unsafe {
        let peb = peb();
        !peb.is_null() && (*peb).being_debugged != 0
    }
}
