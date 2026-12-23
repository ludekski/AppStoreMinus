#!/usr/bin/env bash
set -euo pipefail

# Adjust these variables to match your project
PROJECT_PATH="AppStoreMinus.xcodeproj"
SCHEME="AppStoreMinus"
CONFIGURATION="Release"
DERIVED_DATA_PATH="build/DerivedData"
IPA_STAGING_DIR="build/ipa_root"
TIPA_STAGING_DIR="build/tipa_root"
OUTPUT_IPA_PATH="build/AppStore--.ipa"
OUTPUT_TIPA_PATH="build/AppStore--.tipa"
ENTITLEMENTS_PATH="TrollStore.entitlements"

rm -rf "$DERIVED_DATA_PATH" "$IPA_STAGING_DIR" "$TIPA_STAGING_DIR" "$OUTPUT_IPA_PATH" "$OUTPUT_TIPA_PATH"

xcodebuild \
  -project "$PROJECT_PATH" \
  -scheme "$SCHEME" \
  -configuration "$CONFIGURATION" \
  -sdk iphoneos \
  -derivedDataPath "$DERIVED_DATA_PATH" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  AD_HOC_CODE_SIGNING_ALLOWED=NO

APP_PATH=$(find "$DERIVED_DATA_PATH/Build/Products/${CONFIGURATION}-iphoneos" -maxdepth 1 -name "*.app" | head -n 1)

if [ -z "$APP_PATH" ]; then
  echo "Error: Could not find built .app in $DERIVED_DATA_PATH/Build/Products/${CONFIGURATION}-iphoneos" >&2
  exit 1
fi

APP_BASENAME=$(basename "$APP_PATH")
EXEC_NAME="${APP_BASENAME%.app}"

# 1. Unsigned IPA (for sideloaders like LiveContainer / SideStore)
mkdir -p "$IPA_STAGING_DIR/Payload"
cp -R "$APP_PATH" "$IPA_STAGING_DIR/Payload/"
(
  cd "$IPA_STAGING_DIR"
  zip -qry "../$(basename "$OUTPUT_IPA_PATH")" Payload
)

# 2. TrollStore / TrollStore Lite TIPA (same .app + ldid entitlements)
if ! command -v ldid >/dev/null 2>&1; then
  echo "Error: ldid is required to build the .tipa (brew install ldid)" >&2
  exit 1
fi

if [ ! -f "$ENTITLEMENTS_PATH" ]; then
  echo "Error: Missing $ENTITLEMENTS_PATH" >&2
  exit 1
fi

mkdir -p "$TIPA_STAGING_DIR/Payload"
cp -R "$APP_PATH" "$TIPA_STAGING_DIR/Payload/"
TIPA_APP="$TIPA_STAGING_DIR/Payload/$APP_BASENAME"

rm -rf "$TIPA_APP/_CodeSignature" "$TIPA_APP/embedded.mobileprovision"

# Sign any embedded binaries/frameworks/extensions first, then main executable with entitlements
while IFS= read -r -d '' bin; do
  ldid -S "$bin"
done < <(find "$TIPA_APP" \( -name "*.dylib" -o -path "*.framework/*" -o -path "*.appex/*" \) -type f -print0)

ldid -S"$ENTITLEMENTS_PATH" "$TIPA_APP/$EXEC_NAME"

(
  cd "$TIPA_STAGING_DIR"
  zip -qry "../$(basename "$OUTPUT_TIPA_PATH")" Payload
)

echo "Created unsigned IPA at:  $OUTPUT_IPA_PATH"
echo "Created TrollStore TIPA at: $OUTPUT_TIPA_PATH"
