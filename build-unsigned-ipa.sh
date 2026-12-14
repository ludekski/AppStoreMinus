#!/usr/bin/env bash
set -euo pipefail

# Adjust these variables to match your project
PROJECT_PATH="AppStoreMinus.xcodeproj"
SCHEME="AppStoreMinus"
CONFIGURATION="Release"
DERIVED_DATA_PATH="build/DerivedData"
IPA_STAGING_DIR="build/ipa_root"
OUTPUT_IPA_PATH="build/AppStore--.ipa"

rm -rf "$DERIVED_DATA_PATH" "$IPA_STAGING_DIR" "$OUTPUT_IPA_PATH"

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

mkdir -p "$IPA_STAGING_DIR/Payload"
cp -R "$APP_PATH" "$IPA_STAGING_DIR/Payload/"

(
  cd "$IPA_STAGING_DIR"
  zip -qry "../$(basename "$OUTPUT_IPA_PATH")" Payload
)

echo "Created unsigned IPA at: $OUTPUT_IPA_PATH"
