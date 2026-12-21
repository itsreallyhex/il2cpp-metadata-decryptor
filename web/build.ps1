# Builds the WebAssembly engine into site/pkg. Needs: rustup target add wasm32-unknown-unknown
# and cargo install wasm-bindgen-cli --version 0.2.100
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
cargo build --release --lib --target wasm32-unknown-unknown
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
wasm-bindgen --target no-modules --out-dir ..\site\pkg "$target\wasm32-unknown-unknown\release\metadata_decryptor_web.wasm"
Write-Host 'Built site\pkg. Serve the site folder, e.g. python -m http.server -d ..\site'
