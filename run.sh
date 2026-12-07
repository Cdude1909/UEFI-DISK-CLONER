
#!/bin/bash

# Exit immediately if any command fails
set -e

# Prompt for the source file location
read -p "Enter the full path to the source file (e.g., /path/to/main.c): " SOURCE_FILE
GNU_EFI_LIB=./gnu-efi
GNU_EFI_INCLUDE=/usr/include/efi

# Derive filenames from the source file
BASE_NAME=$(basename "$SOURCE_FILE" .c)
OBJ_FILE="$BASE_NAME.o"
SO_FILE="$BASE_NAME.so"
EFI_FILE="$BASE_NAME.efi"
BOOT_IMG="boot.img"
MOUNT_DIR=$(mktemp -d)
BIOS_PATH="/usr/share/ovmf/OVMF.fd"

# Step 1: Compile the source file to an object file
echo "Compiling $SOURCE_FILE to $OBJ_FILE..."

gcc \
    -I"$GNU_EFI_INCLUDE" \
    -I"$GNU_EFI_INCLUDE/x86_64" \
    -I"$GNU_EFI_INCLUDE/protocol" \
    -fpic -ffreestanding \
    -fno-stack-protector -fno-stack-check \
    -fshort-wchar -mno-red-zone -maccumulate-outgoing-args \
    -fvisibility=hidden \
    -O2 -DNDEBUG \
    -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
    -c "$SOURCE_FILE" -o "$OBJ_FILE"

# --- 2. Link --------------------------------------------------------
echo "[*] Linking $OBJ_FILE -> $SO_FILE"
ld -shared -Bsymbolic --no-undefined \
    -L"$GNU_EFI_LIB/x86_64/lib" \
    -L"$GNU_EFI_LIB/x86_64/gnuefi" \
    -T"$GNU_EFI_LIB/gnuefi/elf_x86_64_efi.lds" \
    "$GNU_EFI_LIB/x86_64/gnuefi/crt0-efi-x86_64.o" \
    "$OBJ_FILE" \
    -o "$SO_FILE" \
    -lgnuefi -lefi

# --- 3. Convert to EFI app -----------------------------------------
echo "[*] Generating $EFI_FILE"
objcopy \
    -j .text -j .sdata -j .data -j .rodata \
    -j .dynamic -j .dynsym \
    -j .rel -j .rela -j .rel.* -j .rela.* \
    -j .reloc -j .note.* \
    --target efi-app-x86_64 --subsystem=10 \
    "$SO_FILE" "$EFI_FILE"

echo "EFI file creation complete."

# Step 4: Create and prepare the bootable image
echo "Creating and preparing $BOOT_IMG..."
dd if=/dev/zero of="$BOOT_IMG" bs=1M count=128
parted --script "$BOOT_IMG" mklabel gpt mkpart ESP fat32 1MiB 100% set 1 esp on

LOOP_DEV=$(sudo losetup --find --show --partscan "$BOOT_IMG")
sudo mkfs.vfat -F 32 "${LOOP_DEV}p1"
sudo mount "${LOOP_DEV}p1" "$MOUNT_DIR"
sudo mkdir -p "$MOUNT_DIR/EFI/BOOT"
sudo cp "$EFI_FILE" "$MOUNT_DIR/EFI/BOOT/BOOTX64.EFI"
sudo umount "$MOUNT_DIR"
sudo losetup -d "$LOOP_DEV"
rmdir "$MOUNT_DIR"

echo "Bootable image created successfully."

# Step 5: Ask user to test the image in QEMU
echo "Do you want to test the bootable image in QEMU? (y/n)"
read -r RUN_QEMU 
if [ "$RUN_QEMU" == "y" ]; then
    qemu-system-x86_64 -drive file="$BOOT_IMG",format=raw -bios "$BIOS_PATH"

else
    echo "Skipping QEMU test."
fi

# Final message
echo "Process complete. Enjoy testing your EFI application!"

