# Build a debug-signed APK for personal device testing. No release/signing secrets required.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$root = (Get-Location).Path
if (-not $env:ANDROID_HOME) {
    if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_HOME = $env:ANDROID_SDK_ROOT }
    elseif (Test-Path "$env:LOCALAPPDATA\Android\Sdk") { $env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk" }
}
if (-not $env:ANDROID_HOME -or -not (Test-Path "$env:ANDROID_HOME\platforms\android-35\android.jar")) {
    throw 'Install Android SDK Platform 35 and Build Tools 35.0.0 in Android Studio SDK Manager.'
}
if (-not $env:JAVA_HOME) {
    $studioJdk = "$env:ProgramFiles\Android\Android Studio\jbr"
    if (Test-Path "$studioJdk\bin\java.exe") { $env:JAVA_HOME = $studioJdk }
}
if ($env:JAVA_HOME) { $env:PATH = "$env:JAVA_HOME\bin;$env:PATH" }
if (-not (Get-Command java.exe -ErrorAction SilentlyContinue)) { throw 'Install JDK 17 or use Android Studio embedded JDK.' }
$version = '8.11.1'
$expected = 'f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6'
$cache = Join-Path $env:LOCALAPPDATA 'CleanNetShield\build-tools'
New-Item -ItemType Directory -Force $cache | Out-Null
$archive = Join-Path $cache "gradle-$version-bin.zip"
$gradle = Join-Path $cache "gradle-$version\bin\gradle.bat"
if (-not (Test-Path $archive)) {
    $partial = "$archive.part"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "https://services.gradle.org/distributions/gradle-$version-bin.zip" -OutFile $partial
        if ((Get-FileHash $partial -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'Gradle checksum mismatch.' }
        Move-Item -Force $partial $archive
    } finally { if (Test-Path $partial) { Remove-Item -Force $partial } }
}
if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw "Gradle checksum mismatch: $archive" }
if (-not (Test-Path $gradle)) { Expand-Archive -Path $archive -DestinationPath $cache -Force }
if (-not (Test-Path $gradle)) { throw 'Verified Gradle executable not found.' }
& $gradle --no-daemon :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
if ($LASTEXITCODE -ne 0) { throw "Gradle failed with exit code $LASTEXITCODE." }
$apk = Join-Path $root 'app\build\outputs\apk\debug\app-debug.apk'
$signer = Join-Path $env:ANDROID_HOME 'build-tools\35.0.0\apksigner.bat'
if (-not (Test-Path $apk) -or -not (Test-Path $signer)) { throw 'APK or Android Build Tools 35.0.0 apksigner missing.' }
& $signer verify --verbose $apk
if ($LASTEXITCODE -ne 0) { throw 'APK signature verification failed.' }
$output = Join-Path $root 'CleanNetShield-debug.apk'
Copy-Item $apk $output -Force
Get-FileHash $output -Algorithm SHA256 | Format-List
Write-Host "APK: $output"
