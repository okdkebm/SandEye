//! FFI 绑定模块 - 供 Python 通过 PyO3 调用
//!
//! 此模块将 Rust 核心功能编译为原生 Python 扩展模块。
//! 启用方式: cargo build --features pyo3
//! 使用方式: import safeguard_core

use crate::error::SafeguardError;
use std::path::Path;

/// Python 可调用的扫描结果（JSON 字符串形式）
pub fn py_scan_file(path: &str) -> Result<String, String> {
    let result = crate::scan_file(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&result)
        .map_err(|e| e.to_string())
}

/// Python 可调用的哈希计算
pub fn py_compute_hashes(path: &str) -> Result<String, String> {
    let result = crate::hash::compute_hashes(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&result)
        .map_err(|e| e.to_string())
}

/// Python 可调用的二进制分析
pub fn py_analyze_binary(path: &str) -> Result<String, String> {
    let result = crate::binary::analyze(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&result)
        .map_err(|e| e.to_string())
}

/// Python 可调用的归档分析
pub fn py_analyze_archive(path: &str) -> Result<String, String> {
    let result = crate::archive::analyze(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&result)
        .map_err(|e| e.to_string())
}

/// Python 可调用的 YARA 扫描
pub fn py_yara_scan(path: &str) -> Result<String, String> {
    let result = crate::yara_engine::scan(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&result)
        .map_err(|e| e.to_string())
}

/// Python 可调用的签名验证
pub fn py_verify_signature(path: &str) -> Result<String, String> {
    let result = crate::signature::verify(Path::new(path))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&result)
        .map_err(|e| e.to_string())
}

// 当启用 pyo3 特性时，编译为 Python 扩展模块
#[cfg(feature = "pyo3")]
use pyo3::prelude::*;

#[cfg(feature = "pyo3")]
#[pymodule]
fn safeguard_core(_py: Python, m: &PyModule) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(py_scan_file_py, m)?)?;
    m.add_function(wrap_pyfunction!(py_compute_hashes_py, m)?)?;
    m.add_function(wrap_pyfunction!(py_analyze_binary_py, m)?)?;
    m.add_function(wrap_pyfunction!(py_analyze_archive_py, m)?)?;
    m.add_function(wrap_pyfunction!(py_yara_scan_py, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_signature_py, m)?)?;
    Ok(())
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_scan_file_py(path: String) -> PyResult<String> {
    py_scan_file(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_compute_hashes_py(path: String) -> PyResult<String> {
    py_compute_hashes(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_analyze_binary_py(path: String) -> PyResult<String> {
    py_analyze_binary(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_analyze_archive_py(path: String) -> PyResult<String> {
    py_analyze_archive(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_yara_scan_py(path: String) -> PyResult<String> {
    py_yara_scan(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}

#[cfg(feature = "pyo3")]
#[pyfunction]
fn py_verify_signature_py(path: String) -> PyResult<String> {
    py_verify_signature(&path).map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e))
}