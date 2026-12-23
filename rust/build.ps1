$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    $tools = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    if (Test-Path "$tools\.cargo\bin\cargo.exe") {
        $env:CARGO_HOME = "$tools\.cargo"
        $env:RUSTUP_HOME = "$tools\.rustup"
        $env:Path = "$env:CARGO_HOME\bin;$env:Path"
    }
    if (Test-Path "$tools\.perl\perl\bin\perl.exe") {
        $env:Path = "$tools\.perl\perl\bin;$env:Path"
    }
    cargo build --locked --release
    if ($LASTEXITCODE) { throw "Build failed" }
    cargo test --locked --release
    if ($LASTEXITCODE) { throw "Tests failed" }
} finally {
    Pop-Location
}
