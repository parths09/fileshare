#!/usr/bin/env bash
# Builds a self-contained portable FileShare-x86_64.AppImage.
#
# Usage:
#   ./packaging/build_appimage.sh           # Build natively on current host
#   ./packaging/build_appimage.sh --docker  # Build in Ubuntu 20.04 container (glibc 2.31+ -> runs on ~99% of Linux distros)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
OUT_APPIMAGE="$DIST_DIR/FileShare-x86_64.AppImage"

if [[ "${1:-}" == "--docker" ]]; then
    mkdir -p "$DIST_DIR"
    echo "[1/2] Building portable Ubuntu 20.04 (glibc 2.31) AppImage builder..."
    docker build -f "$ROOT_DIR/packaging/Dockerfile.appimage" -t fileshare-appimage-builder "$ROOT_DIR"
    echo "[2/2] Extracting FileShare-x86_64.AppImage..."
    CID="$(docker create fileshare-appimage-builder)"
    trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
    docker cp "$CID:/out/FileShare-x86_64.AppImage" "$OUT_APPIMAGE"
    chmod +x "$OUT_APPIMAGE"
    echo "Built portable AppImage: $OUT_APPIMAGE ($(du -h "$OUT_APPIMAGE" | awk '{print $1}'))"
    exit 0
fi

BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build-appimage}"
APPDIR="$BUILD_DIR/AppDir"
TOOLS_DIR="$BUILD_DIR/tools"

mkdir -p "$BUILD_DIR" "$DIST_DIR" "$TOOLS_DIR"

echo "[1/5] Building fileshare (static CLI) and fileshare-gui (Qt5)..."
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DFILESHARE_BUILD_GUI=ON \
    -DFILESHARE_BUILD_TESTS=OFF
cmake --build "$BUILD_DIR" -j

if [[ ! -x "$BUILD_DIR/fileshare-gui" ]]; then
    echo "Error: fileshare-gui was not built. Ensure qtbase5-dev is installed." >&2
    exit 1
fi

echo "[2/5] Populating AppDir..."
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/lib" "$APPDIR/usr/plugins" \
         "$APPDIR/usr/share/applications" \
         "$APPDIR/usr/share/icons/hicolor/scalable/apps"

cp "$BUILD_DIR/fileshare" "$APPDIR/usr/bin/fileshare"
cp "$BUILD_DIR/fileshare-gui" "$APPDIR/usr/bin/fileshare-gui"
strip --strip-unneeded "$APPDIR/usr/bin/fileshare-gui" || true

cp "$ROOT_DIR/packaging/fileshare.desktop" "$APPDIR/fileshare.desktop"
cp "$ROOT_DIR/packaging/fileshare.desktop" "$APPDIR/usr/share/applications/fileshare.desktop"
cp "$ROOT_DIR/packaging/fileshare.svg" "$APPDIR/fileshare.svg"
cp "$ROOT_DIR/packaging/fileshare.svg" "$APPDIR/.DirIcon"
cp "$ROOT_DIR/packaging/fileshare.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/fileshare.svg"
cp "$ROOT_DIR/packaging/AppRun" "$APPDIR/AppRun"
chmod +x "$APPDIR/AppRun"

echo "[3/5] Bundling Qt5 plugins and non-system shared libraries..."
QT_PLUGINS_DIR="$(qmake -query QT_INSTALL_PLUGINS)"
mkdir -p "$APPDIR/usr/plugins/platforms" "$APPDIR/usr/plugins/imageformats" \
         "$APPDIR/usr/plugins/iconengines" "$APPDIR/usr/plugins/xcbglintegrations"

# Copy essential Qt5 plugins (xcb platform + SVG icon/image support)
cp -v "$QT_PLUGINS_DIR/platforms/libqxcb.so" "$APPDIR/usr/plugins/platforms/"
if [[ -d "$QT_PLUGINS_DIR/xcbglintegrations" ]]; then
    cp -a "$QT_PLUGINS_DIR/xcbglintegrations/"*.so "$APPDIR/usr/plugins/xcbglintegrations/" 2>/dev/null || true
fi
if [[ -f "$QT_PLUGINS_DIR/iconengines/libqsvgicon.so" ]]; then
    cp -a "$QT_PLUGINS_DIR/iconengines/libqsvgicon.so" "$APPDIR/usr/plugins/iconengines/"
fi
if [[ -f "$QT_PLUGINS_DIR/imageformats/libqsvg.so" ]]; then
    cp -a "$QT_PLUGINS_DIR/imageformats/libqsvg.so" "$APPDIR/usr/plugins/imageformats/"
fi

# Standard AppImage excludelist (base OS / GPU / X11 libs that must come from the target host)
is_excluded() {
    case "$(basename "$1")" in
        linux-vdso.so*|ld-linux*.so*|libc.so.*|libm.so.*|libdl.so.*|librt.so.*|libpthread.so.*|\
        libresolv.so.*|libutil.so.*|libnsl.so.*|libnss_*.so*|libanl.so.*|libmvec.so.*|\
        libgcc_s.so.*|libstdc++.so.*|libGL.so.*|libGLX.so.*|libGLdispatch.so.*|libEGL.so.*|\
        libOpenGL.so.*|libdrm.so.*|libgbm.so.*|libvulkan.so.*|\
        libX11.so.*|libX11-xcb.so.*|libXext.so.*|libXrender.so.*|libXi.so.*|libXfixes.so.*|\
        libXrandr.so.*|libXcursor.so.*|libXdamage.so.*|libXcomposite.so.*|libXinerama.so.*|\
        libxcb.so.*|libfontconfig.so.*|libfreetype.so.*|libexpat.so.*|libz.so.*|\
        libglib-2.0.so.*|libgobject-2.0.so.*|libgio-2.0.so.*|libgmodule-2.0.so.*|libgthread-2.0.so.*|\
        libdbus-1.so.*|libsystemd.so.*|libudev.so.*|libuuid.so.*|libgpg-error.so.*|libasound.so.*)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

bundle_deps() {
    local target="$1"
    ldd "$target" 2>/dev/null | awk '/=> \// {print $3}' | while read -r lib; do
        [[ -z "$lib" || ! -e "$lib" ]] && continue
        if is_excluded "$lib"; then
            continue
        fi
        local base
        base="$(basename "$lib")"
        if [[ ! -f "$APPDIR/usr/lib/$base" ]]; then
            cp -L "$lib" "$APPDIR/usr/lib/$base"
            chmod 755 "$APPDIR/usr/lib/$base"
        fi
    done
}

# Collect transitive dependencies across binary + plugins + copied libs
bundle_deps "$APPDIR/usr/bin/fileshare-gui"
for so in "$APPDIR"/usr/plugins/*/*.so; do
    [[ -f "$so" ]] && bundle_deps "$so"
done
for pass in 1 2 3; do
    for so in "$APPDIR"/usr/lib/*.so*; do
        [[ -f "$so" ]] && bundle_deps "$so"
    done
done

echo "[4/5] Acquiring appimagetool..."
APPIMAGETOOL=""
if command -v appimagetool >/dev/null 2>&1; then
    APPIMAGETOOL="$(command -v appimagetool)"
elif [[ -x "$TOOLS_DIR/appimagetool-x86_64.AppImage" ]]; then
    APPIMAGETOOL="$TOOLS_DIR/appimagetool-x86_64.AppImage"
else
    echo "Downloading appimagetool-x86_64.AppImage..."
    curl -fsSL -o "$TOOLS_DIR/appimagetool-x86_64.AppImage" \
        "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage"
    chmod +x "$TOOLS_DIR/appimagetool-x86_64.AppImage"
    APPIMAGETOOL="$TOOLS_DIR/appimagetool-x86_64.AppImage"
fi

echo "[5/5] Packaging $OUT_APPIMAGE..."
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$APPIMAGETOOL" --no-appstream "$APPDIR" "$OUT_APPIMAGE"
chmod +x "$OUT_APPIMAGE"

echo "Done! AppImage created at: $OUT_APPIMAGE ($(du -h "$OUT_APPIMAGE" | awk '{print $1}'))"
