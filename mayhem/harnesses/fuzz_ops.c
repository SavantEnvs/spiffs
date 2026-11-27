/*
 * fuzz_ops: replay an API op-stream over a freshly formatted RAM flash.
 *
 * A libFuzzer port of upstream's AFL model, run_fuzz_test() in src/test/test_bugreports.c
 * (the `afl_test` test, FUZZING.md); same input format so upstream's afltests/ seeds apply:
 * byte 0 picks page/erase/block size and block count, then (opcode, arg) byte pairs drive
 * SPIFFS_open/read/write/lseek/close/remove/rename/fflush/check and an unmount+remount cycle
 * (kept in memory here instead of upstream's /tmp dump).
 *
 * Like upstream's test bench (test_spiffs.c _write/_read/_erase with abort_on_error), the flash
 * emulator aborts when SPIFFS accesses outside its region or programs a 0 bit back to 1 (blind
 * writes to a page header's flags byte excepted, as upstream allows) — both are
 * SPIFFS driving the flash chip wrongly, the bugs this model exists to find.
 *
 * State: flash, fs struct, buffers and fds are rebuilt per input.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "spiffs.h"
#include "spiffs_nucleus.h"

#define MAX_FLASH (65536u * 11u) /* largest geometry: block (4096 << 3) << 1, 4 + 7 blocks */
static u8_t flash[MAX_FLASH];
static u32_t flash_size;
static spiffs fs;
static spiffs_config cfg;
static u8_t work[16384 * 2];
static u8_t fds[64 * 16];
static u8_t cache[(16384 + 64) * 8];

static const uint8_t *in;
static size_t in_len, in_pos;
static int next_byte(void) { return in_pos < in_len ? in[in_pos++] : -1; }
static void unget_byte(void) { if (in_pos > 0) in_pos--; }

static void check_range(u32_t addr, u32_t size, const char *what) {
  if (addr > flash_size || size > flash_size - addr) {
    fprintf(stderr, "FATAL %s out of range: addr %08x size %08x flash %08x\n", what, addr, size, flash_size);
    abort();
  }
}

static s32_t hal_read(spiffs *f, u32_t addr, u32_t size, u8_t *dst) {
  (void)f;
  check_range(addr, size, "read");
  memcpy(dst, &flash[addr], size);
  return SPIFFS_OK;
}

static s32_t hal_write(spiffs *f, u32_t addr, u32_t size, u8_t *src) {
  (void)f;
  check_range(addr, size, "write");
  for (u32_t i = 0; i < size; i++) {
#if !SPIFFS_NO_BLIND_WRITES
    /* blind writes to a page header's flags byte are allowed, as in upstream's bench */
    if (((addr + i) & (cfg.log_page_size - 1)) == offsetof(spiffs_page_header, flags)) {
      flash[addr + i] &= src[i];
      continue;
    }
#endif
    if (((flash[addr + i] ^ src[i]) & src[i]) != 0) {
      fprintf(stderr, "FATAL trying to write %02x to %02x at addr %08x\n", src[i], flash[addr + i], addr + i);
      abort();
    }
    flash[addr + i] &= src[i];
  }
  return SPIFFS_OK;
}

static s32_t hal_erase(spiffs *f, u32_t addr, u32_t size) {
  (void)f;
  check_range(addr, size, "erase");
  memset(&flash[addr], 0xff, size);
  return SPIFFS_OK;
}

static int do_mount(void) {
  return SPIFFS_mount(&fs, &cfg, work, fds, sizeof(fds), cache, sizeof(cache), 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  in = data; in_len = size; in_pos = 0;
  int setup = next_byte();
  if (setup < 0) return 0;

  /* geometry, as in run_fuzz_test() */
  u32_t page_size = 128u << (setup & 3); setup >>= 2;
  u32_t erase_size = 4096u << (setup & 3); setup >>= 2;
  u32_t block_size = erase_size << (setup & 1); setup >>= 1;
  u32_t blocks = 4u + (setup & 7);
  flash_size = blocks * block_size;
  memset(flash, 0xff, flash_size);

  memset(&fs, 0, sizeof(fs));
  memset(&cfg, 0, sizeof(cfg));
  cfg.hal_read_f = hal_read;
  cfg.hal_write_f = hal_write;
  cfg.hal_erase_f = hal_erase;
  cfg.phys_size = flash_size;
  cfg.phys_addr = 0;
  cfg.phys_erase_block = erase_size;
  cfg.log_block_size = block_size;
  cfg.log_page_size = page_size;

  s32_t res = do_mount();
  if (res == SPIFFS_OK) SPIFFS_unmount(&fs);
  if (SPIFFS_format(&fs) != SPIFFS_OK) return 0;
  if (do_mount() != SPIFFS_OK) return 0;
  fs.fd_count = 4;

  static const int maxfds = 4;
  spiffs_file fd[4];
  int openindex[4];
  for (int i = 0; i < 4; i++) { fd[i] = -1; openindex[i] = -1; }

  char filename[8][128];
  for (int i = 0; i < 8; i++) {
    snprintf(filename[i], sizeof(filename[i]), "%dfile%d.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxasdasdasdadxxxxxxxxxxxxxxxxxxx", i, i);
    filename[i][9 + 2 * i] = 0;
  }
  static const int modes[8] = {SPIFFS_RDONLY, SPIFFS_RDWR, SPIFFS_RDWR|SPIFFS_TRUNC, SPIFFS_RDWR|SPIFFS_CREAT,
      SPIFFS_RDWR|SPIFFS_CREAT|SPIFFS_TRUNC, SPIFFS_WRONLY|SPIFFS_CREAT|SPIFFS_TRUNC,
      SPIFFS_RDWR|SPIFFS_CREAT|SPIFFS_TRUNC|SPIFFS_DIRECT, SPIFFS_WRONLY};

  char buff[2048];
  char rbuff[2048];
  for (int i = 0; i < (int)sizeof(buff); i++) buff[i] = (char)(i * 19);

  int c;
  while ((c = next_byte()) >= 0) {
    if (c <= ' ') continue;
    int arg = next_byte();
    if (arg < 0) break;
    int fdn = ((arg >> 6) & 3) % maxfds;
    int i;
    switch (c) {
    case 'O':
      if (fd[fdn] >= 0) {
        SPIFFS_close(&fs, fd[fdn]);
        openindex[fdn] = -1;
        fd[fdn] = -1;
      }
      {
        int index = (arg >> 3) & 7;
        for (i = 0; i < 4; i++) if (openindex[i] == index) break;
        if (i < 4) break;
      }
      fd[fdn] = SPIFFS_open(&fs, filename[(arg >> 3) & 7], modes[arg & 7], 0);
      if (fd[fdn] >= 0) openindex[fdn] = (arg >> 3) & 7;
      break;
    case 'S':
      if (fd[fdn] >= 0) {
        int offset = (14 << (arg & 7)) + arg;
        if (arg & 16) offset = -offset;
        SPIFFS_lseek(&fs, fd[fdn], offset, (arg & 63) % 3);
      }
      break;
    case 'R':
      if (fd[fdn] >= 0) SPIFFS_read(&fs, fd[fdn], rbuff, (15 << (arg & 7)) + (arg & 127));
      break;
    case 'W':
      if (fd[fdn] >= 0) SPIFFS_write(&fs, fd[fdn], buff, (15 << (arg & 7)) + (arg & 127));
      break;
    case 'C':
      if (fd[fdn] >= 0) SPIFFS_close(&fs, fd[fdn]);
      fd[fdn] = -1;
      openindex[fdn] = -1;
      break;
    case 'b': {
      int add = next_byte();
      for (i = 0; i < (int)sizeof(buff); i++) buff[i] = (char)(add + i * arg);
      break;
    }
    case 'f':
      if (fd[fdn] >= 0) SPIFFS_fflush(&fs, fd[fdn]);
      break;
    case 'd': {
      int index = arg & 7;
      for (i = 0; i < 4; i++) if (openindex[i] == index) break;
      if (i < 4) break;
      SPIFFS_remove(&fs, filename[arg & 7]);
      break;
    }
    case 'r': {
      int index = arg & 7;
      for (i = 0; i < 4; i++) if (openindex[i] == index) break;
      if (i < 4) break;
      SPIFFS_rename(&fs, filename[arg & 7], filename[(arg >> 3) & 7]);
      break;
    }
    case 'U':
      unget_byte();
      for (i = 0; i < 4; i++) fd[i] = -1;
      /* upstream dumps the flash to a file and mounts it again without unmounting; the
       * in-memory equivalent is a fresh mount over the same flash contents */
      memset(&fs, 0, sizeof(fs));
      if (do_mount() != SPIFFS_OK) return 0;
      fs.fd_count = 4;
      SPIFFS_check(&fs);
      break;
    case 'c':
      SPIFFS_check(&fs);
      unget_byte();
      break;
    default:
      unget_byte();
      break;
    }
  }
  for (int i = 0; i < 4; i++) if (fd[i] >= 0) SPIFFS_close(&fs, fd[i]);
  SPIFFS_unmount(&fs);
  return 0;
}
