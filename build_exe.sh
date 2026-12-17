#!/bin/bash
# 构建 EasyMo_OTAHero.exe + EasyMo_OTAHero_Pkg.exe (wine + Windows Python + PyInstaller)
set -u
export WINEPREFIX=/root/.wine64
export WINEDEBUG=-all
WINPY=/opt/winpy/pyx/tools/python.exe
WINE=/usr/lib/wine/wine64
SRC='Z:\workspace\EasyMo_OTAHero'
DIST='Z:\workspace\EasyMo_OTAHero\dist'
WORK='Z:\workspace\EasyMo_OTAHero\build_win'
HOOK='Z:\workspace\toolbox_build\hook_utf8.py'

cd "$WINPY" 2>/dev/null

timeout 900 $WINE "$WINPY" -m PyInstaller \
    --onefile --console --clean --noconfirm \
    --name EasyMo_OTAHero \
    --runtime-hook "$HOOK" \
    --paths "$SRC" \
    --hidden-import ota_pkg --hidden-import kp01 \
    --distpath "$DIST" --workpath "$WORK" --specpath "$WORK" \
    "$SRC\\ota_push.py" 2>&1 | grep -E "ERROR|error:|Build complete|Traceback|completed successfully" | head -12

timeout 600 $WINE "$WINPY" -m PyInstaller \
    --onefile --console --clean --noconfirm \
    --name EasyMo_OTAHero_Pkg \
    --runtime-hook "$HOOK" \
    --distpath "$DIST" --workpath "$WORK" --specpath "$WORK" \
    "$SRC\\ota_pkg.py" 2>&1 | grep -E "ERROR|error:|Build complete|Traceback|completed successfully" | head -12

ls -la /workspace/EasyMo_OTAHero/dist/
