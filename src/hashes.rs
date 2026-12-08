//! 编译期 API 名哈希
//!
//! `mh!("kernel32.dll")` / `fh!("OpenProcess")` 在**编译期**由 const fn
//! 求值成 u32 常量，字面量不会留在二进制里，也没有运行时解密循环。
//! 盐来自 build.rs 生成的 `config::HASH_SALT`，每次构建不同。

/// 模块名哈希（ASCII，匹配运行时对 UTF-16 模块名的处理）
#[macro_export]
macro_rules! mh {
    ($s:literal) => {{
        const H: u32 = $crate::api::hash_module_bytes($s.as_bytes(), $crate::config::HASH_SALT);
        H
    }};
}

/// 函数名哈希（区分大小写）
#[macro_export]
macro_rules! fh {
    ($s:literal) => {{
        const H: u32 = $crate::api::hash_function_bytes($s.as_bytes(), $crate::config::HASH_SALT);
        H
    }};
}
