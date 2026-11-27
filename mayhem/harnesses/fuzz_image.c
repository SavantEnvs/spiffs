/*
 * fuzz_image: mount a fuzzer-supplied SPIFFS flash image and walk it through the public API.
 *
 * Input: byte 0 = op flags, the rest = raw flash contents (padded with 0xff = erased flash),
 * 4..16 logical blocks of 4096 bytes, 256-byte pages. The flash is RAM: read = memcpy,
 * write = AND (NOR flash only clears bits), erase = 0xff.
 *
 * Reaches: spiffs_nucleus.c lookup/index/header parsing on mount and lookups, spiffs_hydrogen.c
 * readdir/stat/open/read (spiffs_read_dir_v copies the object name read from flash),
 * spiffs_check.c, spiffs_gc.c and spiffs_cache.c.
 *
 * State: everything (flash, fs struct, buffers) is reset per input.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "spiffs.h"

#define PAGE_SZ   256u
#define BLOCK_SZ  4096u
#define MIN_BLOCKS 4u
#define MAX_BLOCKS 16u

static u8_t flash[MAX_BLOCKS * BLOCK_SZ];
static u32_t flash_size;
static spiffs fs;
static u8_t work[PAGE_SZ * 2];
static u8_t fds[32 * 4 * 8];
static u8_t cache[(PAGE_SZ + 64) * 8];
static u8_t rbuf[4096];

static int in_range(u32_t addr, u32_t size) {
  return addr <= flash_size && size <= flash_size - addr;
}

static s32_t hal_read(spiffs *f, u32_t addr, u32_t size, u8_t *dst) {
  (void)f;
  if (!in_range(addr, size)) return -1;
  memcpy(dst, &flash[addr], size);
  return SPIFFS_OK;
}

static s32_t hal_write(spiffs *f, u32_t addr, u32_t size, u8_t *src) {
  (void)f;
  if (!in_range(addr, size)) return -1;
  for (u32_t i = 0; i < size; i++) flash[addr + i] &= src[i];
  return SPIFFS_OK;
}

static s32_t hal_erase(spiffs *f, u32_t addr, u32_t size) {
  (void)f;
  if (!in_range(addr, size)) return -1;
  memset(&flash[addr], 0xff, size);
  return SPIFFS_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  u8_t flags = data[0];
  data++; size--;

  u32_t blocks = (u32_t)((size + BLOCK_SZ - 1) / BLOCK_SZ);
  if (blocks < MIN_BLOCKS) blocks = MIN_BLOCKS;
  if (blocks > MAX_BLOCKS) blocks = MAX_BLOCKS;
  flash_size = blocks * BLOCK_SZ;
  memset(flash, 0xff, sizeof(flash));
  memcpy(flash, data, size < flash_size ? size : flash_size);

  memset(&fs, 0, sizeof(fs));
  spiffs_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.hal_read_f = hal_read;
  cfg.hal_write_f = hal_write;
  cfg.hal_erase_f = hal_erase;
  cfg.phys_size = flash_size;
  cfg.phys_addr = 0;
  cfg.phys_erase_block = BLOCK_SZ;
  cfg.log_block_size = BLOCK_SZ;
  cfg.log_page_size = PAGE_SZ;

  if (SPIFFS_mount(&fs, &cfg, work, fds, sizeof(fds), cache, sizeof(cache), 0) != SPIFFS_OK)
    return 0;

  spiffs_DIR d;
  struct spiffs_dirent e;
  struct spiffs_dirent first;
  int have_first = 0;
  if (SPIFFS_opendir(&fs, "/", &d)) {
    int n = 0;
    while (n++ < 64 && SPIFFS_readdir(&d, &e)) {
      if (!have_first) { first = e; have_first = 1; }
      spiffs_stat st;
      SPIFFS_stat(&fs, (const char *)e.name, &st);
      spiffs_file fh = SPIFFS_open_by_dirent(&fs, &e, SPIFFS_RDONLY, 0);
      if (fh >= 0) {
        SPIFFS_fstat(&fs, fh, &st);
        SPIFFS_read(&fs, fh, rbuf, sizeof(rbuf));
        SPIFFS_lseek(&fs, fh, 0, SPIFFS_SEEK_SET);
        SPIFFS_read(&fs, fh, rbuf, 17);
        SPIFFS_close(&fs, fh);
      }
    }
    SPIFFS_closedir(&d);
  }

  if (flags & 0x01) {
    spiffs_file fh = SPIFFS_open(&fs, "fuzzfile", SPIFFS_CREAT | SPIFFS_RDWR | SPIFFS_APPEND, 0);
    if (fh >= 0) {
      SPIFFS_write(&fs, fh, (void *)data, size < 600 ? (s32_t)size : 600);
      SPIFFS_close(&fs, fh);
    }
  }
  if ((flags & 0x02) && have_first) {
    spiffs_file fh = SPIFFS_open_by_dirent(&fs, &first, SPIFFS_RDWR, 0);
    if (fh >= 0) {
      if (flags & 0x40) SPIFFS_ftruncate(&fs, fh, 3);
      else SPIFFS_fremove(&fs, fh);
      SPIFFS_close(&fs, fh);
    }
  }
  u32_t total, used;
  SPIFFS_info(&fs, &total, &used);
  if (flags & 0x04) SPIFFS_check(&fs);
  if (flags & 0x08) SPIFFS_gc_quick(&fs, 0);
  if (flags & 0x10) SPIFFS_gc(&fs, PAGE_SZ * 4);
  if (flags & 0x20) {
    SPIFFS_unmount(&fs);
    if (SPIFFS_mount(&fs, &cfg, work, fds, sizeof(fds), cache, sizeof(cache), 0) != SPIFFS_OK)
      return 0;
    SPIFFS_info(&fs, &total, &used);
  }
  SPIFFS_unmount(&fs);
  return 0;
}
