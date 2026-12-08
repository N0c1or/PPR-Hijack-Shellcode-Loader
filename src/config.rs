//! 编译期配置（由 build.rs 从 config.ini 生成）

include!(concat!(env!("OUT_DIR"), "/config.rs"));

/// 运行时解密后的 shellcode
pub fn shellcode() -> Vec<u8> {
    crate::payload::shellcode()
}
