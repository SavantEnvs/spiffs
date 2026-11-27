/*
 * gen_image_seeds: writes the committed fuzz_image seeds (mayhem/fuzz_image/testsuite/).
 * Not part of the build; regenerate with the same defines as fuzz_image in build.sh:
 *   clang -Isrc -Isrc/default -Isrc/test -DNO_TEST \
 *     -DSPIFFS_USE_MAGIC=0 -DSPIFFS_USE_MAGIC_LENGTH=0 mayhem/harnesses/gen_image_seeds.c \
 *     src/spiffs_*.c -o /tmp/gen && /tmp/gen mayhem/fuzz_image/testsuite
 * Each seed is: one flags byte + a flash image formatted and populated through the public API.
 */
#include <stdio.h>
#include <string.h>
#include "spiffs.h"

#define PAGE_SZ 256u
#define BLOCK_SZ 4096u
#define BLOCKS 8u
static u8_t flash[BLOCKS * BLOCK_SZ];
static spiffs fs;
static u8_t work[PAGE_SZ * 2], fds[32 * 4 * 8], cache[(PAGE_SZ + 64) * 8];

static s32_t rd(spiffs *f, u32_t a, u32_t s, u8_t *d) { (void)f; memcpy(d, &flash[a], s); return 0; }
static s32_t wr(spiffs *f, u32_t a, u32_t s, u8_t *src) { (void)f; for (u32_t i = 0; i < s; i++) flash[a + i] &= src[i]; return 0; }
static s32_t er(spiffs *f, u32_t a, u32_t s) { (void)f; memset(&flash[a], 0xff, s); return 0; }

static void mk(const char *dir, const char *name, u8_t flags) {
  char p[512];
  snprintf(p, sizeof(p), "%s/%s", dir, name);
  FILE *f = fopen(p, "wb");
  fputc(flags, f);
  fwrite(flash, 1, sizeof(flash), f);
  fclose(f);
}

static void put(const char *name, const char *data, int len) {
  spiffs_file fh = SPIFFS_open(&fs, name, SPIFFS_CREAT | SPIFFS_TRUNC | SPIFFS_RDWR, 0);
  SPIFFS_write(&fs, fh, (void *)data, len);
  SPIFFS_close(&fs, fh);
}

int main(int argc, char **argv) {
  const char *dir = argc > 1 ? argv[1] : ".";
  spiffs_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.hal_read_f = rd; cfg.hal_write_f = wr; cfg.hal_erase_f = er;
  cfg.phys_size = sizeof(flash); cfg.phys_erase_block = BLOCK_SZ;
  cfg.log_block_size = BLOCK_SZ; cfg.log_page_size = PAGE_SZ;
  memset(flash, 0xff, sizeof(flash));
  SPIFFS_mount(&fs, &cfg, work, fds, sizeof(fds), cache, sizeof(cache), 0);
  SPIFFS_unmount(&fs);
  SPIFFS_format(&fs);
  if (SPIFFS_mount(&fs, &cfg, work, fds, sizeof(fds), cache, sizeof(cache), 0) != SPIFFS_OK) return 1;
  mk(dir, "empty_fs", 0x00);

  static char big[3000];
  for (int i = 0; i < (int)sizeof(big); i++) big[i] = (char)('a' + i % 26);
  const char *longname = "abcdefghijklmnopqrstuvwxyz01234"; /* 31 chars + NUL = SPIFFS_OBJ_NAME_LEN */
  put(longname, "hello", 5);
  put("small.txt", "spiffs seed file\n", 17);
  put("big.bin", big, sizeof(big));
  SPIFFS_remove(&fs, "small.txt");
  put("small2.txt", "again\n", 6);
  SPIFFS_unmount(&fs);
  mk(dir, "three_files", 0x00);
  mk(dir, "three_files_all_ops", 0x3f);

  /* the object index header's name field, and the bytes after it, filled with non-NUL bytes:
   * spiffs_read_dir_v copies the name read from flash (upstream fix 54cf8d349e) */
  for (u32_t i = 0; i + 48 <= sizeof(flash); i++) {
    if (memcmp(&flash[i], longname, 31) == 0 && flash[i + 31] == 0) memset(&flash[i + 31], 'Z', 16);
  }
  mk(dir, "unterminated_name", 0x00);
  return 0;
}
