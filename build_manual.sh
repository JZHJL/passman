#!/data/data/com.termux/files/usr/bin/bash
# 密阁 2.0 构建脚本（Termux，qemu 模拟 x86_64 aapt2 + javac + d8 + apksigner）
set -e

SDK=~/app/android-sdk
BT=$SDK/build-tools/34.0.0
# 编译期用 android-34（MediaStore API 29+ 引用）；d8 --lib 用 android-28（android-34 jar 会让 D8 8.2.2 NPE）
COMPILE_JAR=$SDK/platforms/android-34/android.jar
D8_LIB_JAR=$SDK/platforms/android-28/android.jar
# D8 8.2.2 与 JDK 21 javac 产物不兼容，必须用 JDK 17 编译
JAVAC=$PREFIX/lib/jvm/java-17-openjdk/bin/javac
SRC=app/src/main
KS=~/.android/debug.keystore
OUT=~/passman_v2.1.apk
LIBS=$(ls app/libs/*.jar 2>/dev/null | tr '\n' ':')
LIBS_FILES=$(ls app/libs/*.jar 2>/dev/null)

# BC jar 里的 module-info.class 会让 D8 NPE，先剥离（Android 不需要）
rm -rf build_libs && mkdir -p build_libs
for j in $LIBS_FILES; do
  cp "$j" build_libs/
  zip -q -d "build_libs/$(basename $j)" module-info.class 2>/dev/null || true
done
D8_LIBS=$(ls build_libs/*.jar 2>/dev/null | tr '\n' ' ')

# qemu 模拟 x86_64 aapt2（官方版，需要 Debian amd64 glibc root）
AAPT2="qemu-x86_64 -L $HOME/x86root $BT/aapt2"

rm -rf gen classes dexout compiled unsigned.apk
mkdir -p gen classes dexout compiled

echo "[1/5] aapt2 compile + link（qemu 模拟）..."
$AAPT2 compile --dir $SRC/res -o compiled/
$AAPT2 link -o unsigned.apk -I $COMPILE_JAR \
  --manifest $SRC/AndroidManifest.xml \
  -A $SRC/assets \
  --min-sdk-version 26 --target-sdk-version 34 \
  --java gen $(find compiled -name "*.flat")
echo "    资源打包 OK"

echo "[2/5] javac 编译（JDK 17）..."
$JAVAC -source 17 -target 17 -Xlint:-options \
  -classpath "$COMPILE_JAR:$LIBS" -d classes \
  $(find gen $SRC/java -name "*.java")
echo "    编译 OK"

echo "[3/5] d8 转 dex（含 BouncyCastle）..."
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 \
  --lib $D8_LIB_JAR --min-api 26 --release \
  --output dexout $(find classes -name "*.class") $D8_LIBS
echo "    dex OK: $(ls dexout/*.dex 2>/dev/null | wc -l) 个 dex"

echo "[4/5] dex 并入 APK..."
(cd dexout && zip -q -u ../unsigned.apk *.dex)
echo "    合并 OK"

echo "[5/5] apksigner 签名..."
java -jar $BT/lib/apksigner.jar sign \
  --ks $KS --ks-pass pass:android --ks-key-alias androiddebugkey \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out $OUT unsigned.apk

rm -rf gen classes dexout compiled unsigned.apk build_libs
echo "======================================"
echo "完成: $OUT"
ls -la $OUT
