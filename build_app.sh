#!/usr/bin/env bash
set -e

# Change directory to script's directory
cd "$(dirname "$0")"

echo "=== NetScanner Compilation Script ==="

# Terminate any running instances of the app to prevent build resource locks
pkill -f NetScanner || true

# Check Python environment
if [ ! -d ".venv" ]; then
    echo "Error: Virtual environment (.venv) not found. Please run ./run.sh first."
    exit 1
fi

# Activate virtualenv
echo "Activating virtual environment..."
source .venv/bin/activate

# Install requirements (which now includes pywebview, pyinstaller, pyobjc)
echo "Installing package requirements..."
pip install -r requirements.txt

# Generate .icns file if app_icon.png is present
if [ -f "app_icon.png" ]; then
    echo "Generating high-resolution macOS application icon..."
    # Convert format to PNG in case input is JPEG
    sips -s format png app_icon.png --out app_icon_real.png &>/dev/null
    
    mkdir -p NetScanner.iconset
    sips -z 16 16 app_icon_real.png --out NetScanner.iconset/icon_16x16.png &>/dev/null
    sips -z 32 32 app_icon_real.png --out NetScanner.iconset/icon_16x16@2x.png &>/dev/null
    sips -z 32 32 app_icon_real.png --out NetScanner.iconset/icon_32x32.png &>/dev/null
    sips -z 64 64 app_icon_real.png --out NetScanner.iconset/icon_32x32@2x.png &>/dev/null
    sips -z 128 128 app_icon_real.png --out NetScanner.iconset/icon_128x128.png &>/dev/null
    sips -z 256 256 app_icon_real.png --out NetScanner.iconset/icon_128x128@2x.png &>/dev/null
    sips -z 256 256 app_icon_real.png --out NetScanner.iconset/icon_256x256.png &>/dev/null
    sips -z 512 512 app_icon_real.png --out NetScanner.iconset/icon_256x256@2x.png &>/dev/null
    sips -z 512 512 app_icon_real.png --out NetScanner.iconset/icon_512x512.png &>/dev/null
    sips -z 1024 1024 app_icon_real.png --out NetScanner.iconset/icon_512x512@2x.png &>/dev/null
    
    iconutil -c icns NetScanner.iconset
    rm -rf NetScanner.iconset
    rm -f app_icon_real.png
fi

# Clean previous build artifacts
echo "Cleaning old build files..."
rm -rf build dist NetScanner.spec

# Compile standalone app bundle
echo "Compiling native NetScanner.app using PyInstaller..."
# --noconsole: hides terminal shell windows
# --name: names the bundle
# --add-data: bundles HTML templates (colon separated format for Unix/macOS)
# --icon: specifies application icon
ICON_ARG=""
if [ -f "NetScanner.icns" ]; then
    ICON_ARG="--icon NetScanner.icns"
fi

pyinstaller --noconsole --name "NetScanner" --add-data "templates:templates" $ICON_ARG gui.py

echo "=== Compilation Complete ==="
echo "You can find your standalone native app at: dist/NetScanner.app"
echo "To open it in Finder, run: open dist/"
