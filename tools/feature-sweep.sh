#!/bin/bash
# Full warning sweep after the embassy_any refactor.
# Every individual embassy feature on host + cross targets, plus the
# baseline matrix (default / force-portable / embassy-all) on all CI targets.
cd "$(dirname "$0")/.." || exit 1

FILTER='^warning: |^error'
# Exclude build.rs informational notes (prefixed mcu-crypto-asm@) and
# cargo's "generated N warnings" summary lines.
EXCLUDE='mcu-crypto-asm@|generated [0-9]+ warning'

fail=0
report() { # label, output
    if [ -n "$2" ]; then
        echo "!!! $1"
        echo "$2"
        fail=1
    fi
}

mapfile -t FEATURES < <(sed -n '/^\[features\]/,/^\[/p' Cargo.toml \
    | sed -n 's/^\(embassy-crypto-[a-z0-9-]*\) = .*/\1/p' | sort -u)
echo "sweeping ${#FEATURES[@]} individual features"

for f in "${FEATURES[@]}"; do
    out=$(cargo check --all-targets --features "$f" 2>&1 | rg "$FILTER" | rg -v "$EXCLUDE")
    report "host all-targets [$f]" "$out"

    out=$(cargo check --target thumbv7em-none-eabihf --features "$f" \
            --test embassy_suites --test crypto_kats 2>&1 | rg "$FILTER" | rg -v "$EXCLUDE")
    report "thumbv7em lib+qtests [$f]" "$out"

    out=$(cargo check --target thumbv7m-none-eabi --features "$f" 2>&1 | rg "$FILTER" | rg -v "$EXCLUDE")
    report "thumbv7m lib [$f]" "$out"
done

echo "sweeping baseline matrix on all CI targets"
for t in thumbv7em-none-eabihf thumbv7em-none-eabi thumbv8m.main-none-eabihf \
         thumbv7m-none-eabi thumbv6m-none-eabi riscv32imc-unknown-none-elf \
         riscv32imac-unknown-none-elf; do
    for feat in "" "force-portable" "embassy-all" "force-portable,embassy-all"; do
        out=$(cargo check --release --target "$t" ${feat:+--features "$feat"} 2>&1 \
              | rg "$FILTER" | rg -v "$EXCLUDE")
        report "matrix $t [$feat]" "$out"
    done
done

echo "host specials"
for feat in "all-features" "embassy-crypto-ml-kem-768,embassy-crypto-sha3-256" \
            "embassy-crypto-ml-dsa-65" \
            "embassy-crypto-x25519,embassy-crypto-poly1305" \
            "embassy-crypto-ed25519,embassy-crypto-sha512" \
            "force-portable,embassy-crypto-sha3-256"; do
    out=$(cargo check --all-targets --features "$feat" 2>&1 | rg "$FILTER" | rg -v "$EXCLUDE")
    report "host special [$feat]" "$out"
done

if [ "$fail" -eq 0 ]; then
    echo "SWEEP_CLEAN"
else
    echo "SWEEP_FOUND_WARNINGS"
fi
