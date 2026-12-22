/* aspect43: correct shapes for a PS5 on a 4:3 screen that squeezes 16:9 to fit.
 *
 * Stays running and changes values in SceShellUI's memory only. No code is
 * patched and nothing on disk is changed apart from its own files in /data, so
 * a restart undoes it.
 *
 *  - Games and apps: ShellUI's "game screen position" is set to 3840x1620.
 *  - Home screen and menus: the interface library (PUI) keeps UIViewport
 *    objects. ShellUI resets the one its screens use all the time, so the
 *    screens are pointed at the renderer's default one, set to 1920x810.
 *  - Listed apps (crop_apps, CROP_PATH): a centred 4:3 crop through the system
 *    zoom rectangle instead, for emulators that output 4:3 inside 16:9.
 *
 * The offsets are for firmware 13.42 ONLY; other versions are refused.
 * To stop it and undo everything, delete RUN_PATH. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#define LOG_PATH "/data/aspect43.log"
#define CHUNK    0x40000
#define LAP      0x80      /* overlap, so nothing is lost at a chunk edge */
#define MAXOBJ   64
#define MAXREG   8192
#define TIME_MAX 70        /* seconds in total */

typedef struct { char pad[45]; char msg[3075]; } notify_t;
int sceKernelSendNotificationRequest(int, notify_t *, size_t, int);
static FILE *lf;
static pid_t pid;
static time_t t0;
static struct { uint64_t a, b; int type; } reg[MAXREG];
static int nreg;
static uint64_t obj[MAXOBJ];
static int nobj;
static unsigned char buf[CHUNK + LAP];
/* Where the interface's objects have been on every start so far. Looked at
 * first; the full search is only for when they are not there. */
#define NEAR_LO 0x882000000UL
#define NEAR_HI 0x890000000UL
static uint64_t wlo = 0, whi = ~0UL;

static void out(const char *f, ...) {
  va_list ap; va_start(ap, f);
  if (lf) { vfprintf(lf, f, ap); fflush(lf); }
  va_end(ap);
}
static void say(const char *m) {
  static notify_t n;
  memset(&n, 0, sizeof n);
  snprintf(n.msg, sizeof n.msg, "%s", m);
  out("%s\n", m);
  sceKernelSendNotificationRequest(0, &n, sizeof n, 0);
}
static int late(void) { return time(NULL) - t0 > TIME_MAX; }
static int rd(uint64_t a, void *p, size_t n) {
  if (a < 0x10000 || a >> 47) return -1;
  return mdbg_copyout(pid, (intptr_t)a, p, n);
}

static int find_pid(void) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0}, count = 0;
  size_t sz = 0; char *b; pid = -1;
  if (sysctl(mib, 4, NULL, &sz, NULL, 0)) return -1;
  sz += sz / 4;
  if (!(b = malloc(sz))) return -1;
  if (sysctl(mib, 4, b, &sz, NULL, 0)) { free(b); return -1; }
  for (char *p = b; p < b + sz;) {
    struct kinfo_proc *k = (struct kinfo_proc *)p;
    if (k->ki_structsize <= 0) break;
    p += k->ki_structsize;
    if (!strcmp(k->ki_comm, "SceShellUI")) { pid = k->ki_pid; count++; }
  }
  free(b);
  return count == 1 ? 0 : -1;
}

static int regions(void) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
  size_t sz = 0; char *b; uint64_t tot[8] = {0}; int n = 0;
  if (sysctl(mib, 4, NULL, &sz, NULL, 0)) { perror("vmmap"); return -1; }
  sz = sz * 4 / 3 + 0x10000;
  if (!(b = malloc(sz))) return -1;
  if (sysctl(mib, 4, b, &sz, NULL, 0)) { free(b); return -1; }
  for (char *p = b; p + 0x40 < b + sz; n++) {
    struct kinfo_vmentry *k = (struct kinfo_vmentry *)p;
    if (k->kve_structsize <= 0) break;
    int rw = (k->kve_protection & 7) == 3, t = k->kve_type & 7;
    if (rw) tot[t] += k->kve_end - k->kve_start;
    if (rw && nreg < MAXREG && k->kve_end > k->kve_start) {
      reg[nreg].a = k->kve_start; reg[nreg].b = k->kve_end; reg[nreg++].type = k->kve_type;
    }
    p += k->kve_structsize;
  }
  free(b);
  out("regions %d, rw %d, MB by type:", n, nreg);
  for (int i = 0; i < 8; i++) out(" %d=%lu", i, (unsigned long)(tot[i] >> 20));
  out("\n");
  return nreg ? 0 : -1;
}

static int ident(uint64_t a, char *s, size_t n) {
  if (rd(a, s, n - 1)) return 0;
  s[n - 1] = 0;
  size_t l = strlen(s);
  if (l < 2 || l >= n - 1) return 0;
  for (size_t i = 0; i < l; i++) if (s[i] < 0x21 || s[i] > 0x7e) return 0;
  return 1;
}
/* class name behind a Mono vtable pointer, remembered per pointer */
static struct { uint64_t vt; char name[48]; } memo[4096];
static const char *cls(uint64_t vt) {
  uint64_t k = 0, q[24]; char a[48], b[48];
  if (vt < 0x10000 || (vt & 7) || vt >> 47) return "";
  unsigned h = (unsigned)((vt >> 3) * 2654435761u) & 4095;
  if (memo[h].vt == vt) return memo[h].name;
  memo[h].vt = vt; memo[h].name[0] = 0;
  if (rd(vt, &k, 8) || (k & 7) || rd(k, q, sizeof q)) return "";
  for (int i = 0; i < 23; i++) {
    if (q[i] < 0x10000 || q[i + 1] < 0x10000) continue;
    if (ident(q[i], a, sizeof a) && ident(q[i + 1], b, sizeof b) &&
        (!strncmp(b, "Sce.", 4) || !strncmp(b, "ReactNative", 11) || !strncmp(b, "System", 6))) {
      memcpy(memo[h].name, a, sizeof a); break;
    }
  }
  return memo[h].name;
}

static void show(uint64_t o) {
  unsigned char d[0x68]; float f[18];
  if (rd(o, d, sizeof d)) return;
  out("obj %#lx q:", (unsigned long)o);
  for (int i = 0x10; i < 0x20; i += 8) { uint64_t v; memcpy(&v, d + i, 8); out(" %#lx", (unsigned long)v); }
  memcpy(f, d + 0x20, sizeof f);
  out(" f:");
  for (int i = 0; i < 18; i++) out(" %.4g", f[i]);
  out("\n");
}

static void scan_objs(uint64_t at, size_t n) {
  static const float want[2] = {1920.0f, 1080.0f};
  for (size_t i = 0x40; i + 8 <= n; i += 4) {
    if (memcmp(buf + i, want, 8)) continue;
    for (size_t back = 0x18; back <= 0x40; back += 4) {
      uint64_t vt, o = at + i - back;
      if (o & 7) continue;
      memcpy(&vt, buf + i - back, 8);
      if (strcmp(cls(vt), "UIViewport")) continue;
      int dup = 0;
      for (int j = 0; j < nobj; j++) dup |= obj[j] == o;
      if (!dup && nobj < MAXOBJ) { obj[nobj++] = o; show(o); }
      break;
    }
  }
}

static void sweep(int main_types, void (*fn)(uint64_t, size_t)) {
  uint64_t bytes = 0, bad = 0;
  for (int r = 0; r < nreg && !late(); r++) {
    int m = reg[r].type == KVME_TYPE_DEFAULT || reg[r].type == KVME_TYPE_SWAP;
    if (m != main_types) continue;
    if (!main_types && reg[r].b - reg[r].a > 0x8000000) continue; /* big GPU blocks */
    uint64_t first = reg[r].a > wlo ? reg[r].a : wlo, end = reg[r].b < whi ? reg[r].b : whi;
    for (uint64_t a = first; a < end && !late(); a += CHUNK) {
      size_t n = end - a > sizeof buf ? sizeof buf : (size_t)(end - a);
      if (n <= LAP) continue;
      if (rd(a, buf, n)) { bad++; continue; }
      bytes += n;
      fn(a, n);
      usleep(200); /* leave room for the interface */
    }
  }
  out("sweep main=%d: %lu MB, %lu unreadable chunks, %d objects, %lds%s\n", main_types,
      (unsigned long)(bytes >> 20), (unsigned long)bad, nobj, (long)(time(NULL) - t0), late() ? " TIME UP" : "");
}

/* Writes go through the kernel's direct map: mdbg writes fail on firmware above
 * 8.20. Both routes must read the same bytes first, and objects are checked
 * right before each write, because the garbage collector may move them. */
int kernel_proc_getpaddr(int pid, unsigned long vaddr, unsigned long *paddr, unsigned long *plen);
extern const intptr_t KERNEL_ADDRESS_DMAP_BASE;

static int wr(uint64_t va, const void *p, size_t n) {
  unsigned long pa = 0, room = 0; unsigned char a[16], b[16];
  if (n > sizeof a || ((va ^ (va + n - 1)) >> 12)) return -1;
  if (kernel_proc_getpaddr(pid, va, &pa, &room) || !pa || room < n) return -2;
  intptr_t k = KERNEL_ADDRESS_DMAP_BASE + (intptr_t)pa;
  if (rd(va, a, n) || kernel_copyout(k, b, n) || memcmp(a, b, n)) return -3;
  if (kernel_copyin(p, k, n)) return -4;
  return rd(va, a, n) || memcmp(a, p, n) ? -5 : 0;
}
/* 1 when o is still a viewport at 0,y 1920xh */
static int is_view(uint64_t o, float y, float h) {
  unsigned char d[0x40]; uint64_t vt; float f[4];
  if (rd(o, d, sizeof d)) return 0;
  memcpy(&vt, d, 8); memcpy(f, d + 0x20, sizeof f);
  return !strcmp(cls(vt), "UIViewport") && f[0] == 0 && f[1] == y && f[2] == 1920 && f[3] == h;
}
static int set_view(uint64_t o, float y0, float h0, float y, float h) {
  static const unsigned char one = 1; int e;
  if (!is_view(o, y0, h0)) return -10;
  if ((e = wr(o + 0x24, &y, 4)) || (e = wr(o + 0x2c, &h, 4))) return e;
  return wr(o + 0x18, &one, 1); /* dirty: recompute the scale */
}
static uint64_t zoom_obj(void) {
  static const char want[] = "SetVideoOutZoomAreaNative"; char got[sizeof want];
  uint64_t root = 0, z = 0, base = (uint64_t)kernel_dynlib_mapbase_addr(pid, 0);
  if (!base || rd(base + 0xf55c94, got, sizeof got) || memcmp(got, want, sizeof want)) return 0;
  if (rd(base + 0x13a8ea0, &root, 8) || rd(root + 0x20, &z, 8) || (z & 7)) return 0;
  return z;
}
static int set_zoom(uint64_t z, const float r[4]) {
  static const unsigned char one = 1; int e = wr(z + 0x40, r, 16);
  return e ? e : wr(z + 2, &one, 1);
}
/* Screens hold two neighbouring pointers (custom, final) to their viewport.
 * Point them at the renderer's default viewport, which keeps its shape. Both
 * objects stay referenced elsewhere, so the garbage collector is not misled. */
#define MAXPAIR 256
static uint64_t pat[MAXPAIR], pval[MAXPAIR]; static int np;
static void scan_pairs(uint64_t at, size_t n) {
  for (size_t i = 0; i + 16 <= n - LAP; i += 8) {
    uint64_t q[2]; memcpy(q, buf + i, 16);
    if (q[0] < 0x10000 || q[0] != q[1]) continue;
    for (int j = 0; j < nobj; j++)
      if (q[0] == obj[j] && np < MAXPAIR) { pat[np] = at + i; pval[np++] = q[0]; }
  }
}
static int in_renderer(uint64_t a) {
  for (uint64_t b = 0x10; b <= 0x40; b += 8) {
    uint64_t v = 0;
    if (!rd(a - b, &v, 8) && !strcmp(cls(v), "UIRenderer")) return 1;
  }
  return 0;
}

/* Resident mode: game/app picture and interface both letterboxed to 16:9.
 * Ends, and undoes everything, when RUN_PATH is removed or replaced. */
#define RUN_PATH "/data/aspect43.run"
static const float Z_FULL[4] = {0, 0, 3840, 2160}, Z_CROP[4] = {480, 0, 2880, 2160}, G_BOX[4] = {0, 270, 3840, 1620};
static uint64_t defv, oldv, scr[MAXPAIR]; static int ns;

/* Apps shown as a centred 4:3 crop of their 16:9 picture instead of a
 * letterbox (4:3 emulators). More title ids can be listed in CROP_PATH, one
 * per line. The crop covers the whole output, so it is only on while such an
 * app is in front; menus go back to the letterbox. */
#define CROP_PATH "/data/aspect43.crop"
static const char *const crop_apps[] = {"PPSA99251" /* OGBox */, "PPSA99203" /* PS5SX2 */};
int sceSystemServiceGetAppFocusedAppStatus(void *status, void *spare);
int sceLncUtilGetAppTitleId(uint32_t app_id, char *title);
int sceLncUtilInitialize(void);

static int excluded(const char *t) {
  char l[64]; int hit = 0;
  for (size_t i = 0; i < sizeof crop_apps / sizeof *crop_apps; i++) hit |= !strncmp(t, crop_apps[i], 9);
  FILE *f = hit ? NULL : fopen(CROP_PATH, "r");
  if (f) { while (!hit && fgets(l, sizeof l, f)) hit = strlen(l) >= 9 && !strncmp(t, l, 9); fclose(f); }
  return hit;
}
/* 1 game or app in front (title filled in), 0 home screen or menus, -1 other or unknown. */
static int game_in_front(char title[16]) {
  static unsigned char st[0x1000], spare[0x1000]; char t[256] = {0}; uint32_t id;
  memset(st, 0, sizeof st);
  if (sceSystemServiceGetAppFocusedAppStatus(st, spare)) return -1;
  memcpy(&id, st, 4);
  if (!id || id == ~0u || sceLncUtilGetAppTitleId(id, t) || strlen(t) < 9) return -1;
  if (!strncmp(t, "NPXS40087", 9)) { strcpy(title, "menus"); return 0; }
  if (!strncmp(t, "NPXS", 4)) return -1; /* system pop-up: keep what is on */
  memcpy(title, t, 9); title[9] = 0;
  return 1;
}

static int ours(void) {
  int p = -1; FILE *f = fopen(RUN_PATH, "r");
  if (!f) return 0;
  if (fscanf(f, "%d", &p) != 1) p = -1;
  fclose(f);
  return p == (int)getpid();
}
static int set_game(uint64_t z, const float g[4]) {
  static const unsigned char one = 1; int e;
  if ((e = wr(z + 0x30, g, 16)) || (e = wr(z + 3, &one, 1))) return e;
  usleep(200000);
  return wr(z + 1, &one, 1);
}
static void add_screens(void) {
  for (int i = 0; i < np; i++) {
    int known = pval[i] != oldv || (pat[i] & 0xfff) > 0xff0;
    for (int j = 0; j < ns; j++) known |= scr[j] == pat[i];
    if (!known && ns < MAXPAIR) { scr[ns++] = pat[i]; out("screen %#lx\n", (unsigned long)pat[i]); }
  }
}
/* Full search: 0 when both viewports and at least one screen were found. */
static int locate(int full) {
  wlo = full ? 0 : NEAR_LO; whi = full ? ~0UL : NEAR_HI;
  nreg = nobj = np = ns = 0; defv = oldv = 0;
  memset(memo, 0, sizeof memo);
  t0 = time(NULL);
  if (regions()) return 1;
  sweep(1, scan_objs);
  if (nobj < 2) return 2;
  sweep(1, scan_pairs);
  if (late() || np == MAXPAIR) return 3;
  for (int i = 0; i < np; i++) if (in_renderer(pat[i])) defv = pval[i];
  for (int i = 0; i < np; i++) {
    if (pval[i] == defv) continue;
    if (oldv && oldv != pval[i]) return 4;
    oldv = pval[i];
  }
  if (!defv || !oldv || !is_view(defv, 0, 1080) || !is_view(oldv, 0, 1080)) return 5;
  add_screens();
  return ns ? 0 : 6;
}
/* Quick look for new screens in the stretch of heap that holds the known ones. */
static void rescan(void) {
  uint64_t lo = defv, hi = defv;
  for (int i = 0; i < ns; i++) {
    if (scr[i] + 0x4000000 < defv || scr[i] > defv + 0x4000000) continue; /* a stray far away */
    if (scr[i] < lo) lo = scr[i];
    if (scr[i] > hi) hi = scr[i];
  }
  lo -= 0x400000; hi += 0x400000; np = 0;
  for (int r = 0; r < nreg; r++) {
    uint64_t a = reg[r].a > lo ? reg[r].a : lo & ~0xfffUL, b = reg[r].b < hi ? reg[r].b : hi;
    for (; a < b; a += CHUNK) {
      size_t n = b - a > sizeof buf ? sizeof buf : (size_t)(b - a) & ~7UL;
      if (n > LAP && !rd(a, buf, n)) scan_pairs(a, n);
      usleep(200);
    }
  }
  add_screens();
}
static int apply_ui(void) {
  uint64_t to[2] = {defv, defv}, q[2]; int n = 0;
  if (is_view(defv, 0, 1080) && set_view(defv, 0, 1080, 135, 810)) return -1;
  if (!is_view(defv, 135, 810)) return -1;
  for (int i = 0; i < ns; i++)
    if (!rd(scr[i], q, 16) && q[0] == oldv && q[1] == oldv && !wr(scr[i], to, 16)) n++;
  return n;
}
static int undo_ui(void) {
  uint64_t q[2]; int e = 0;
  for (int i = 0; i < ns; i++) {
    if (rd(scr[i], q, 16)) continue;
    if (q[0] == defv) e |= wr(scr[i], &oldv, 8);
    if (q[1] == defv) e |= wr(scr[i] + 8, &oldv, 8);
  }
  if (is_view(defv, 135, 810)) e |= set_view(defv, 135, 810, 0, 1080);
  return e;
}
static int resident(void) {
  int have = 0, tries = 0, fixes = 0, lost = 0; pid_t was = pid; time_t next = 0;
  int prev = -1; FILE *f = fopen(RUN_PATH, "r");
  if (f) { if (fscanf(f, "%d", &prev) != 1) prev = -1; fclose(f); }
  f = fopen(RUN_PATH, "w");
  if (!f) { say("auto: cannot write its run file, nothing changed"); return 1; }
  fprintf(f, "%d\n", (int)getpid()); fclose(f);
  if (prev > 0 && !kill(prev, 0)) sleep(3); /* an older copy sees the new file and lets go */
  time_t up = time(NULL);
  char now[16] = "", last[16] = "", cur[16] = ""; int own = 0;
  sceLncUtilInitialize();
  for (unsigned tick = 0;; tick++, usleep(250000)) {
    if (!ours()) break;
    if (tick % 40 == 0) fixes = 0; /* about 10 s */
    if (game_in_front(now) >= 0) { /* must be the same twice running */
      if (!strcmp(now, last) && strcmp(now, cur)) {
        int c = excluded(now);
        strcpy(cur, now); if (c != own) fixes = 0;
        own = c;
        out("in front: %s, %s\n", cur, own ? "crop" : "letterbox");
      }
      strcpy(last, now);
    }
    if (find_pid()) { have = 0; continue; }
    if (pid != was) { was = pid; have = 0; tries = 0; next = 0; up = time(NULL);
      out("ShellUI restarted, pid %d\n", (int)pid); }
    uint64_t z = zoom_obj(); unsigned char h[0x50]; float g[4], zr[4];
    if (z && !rd(z, h, sizeof h) && !h[0x2c] && !h[0x0b] && fixes < 5) {
      memcpy(g, h + 0x30, 16); memcpy(zr, h + 0x40, 16);
      /* Only ever between our own values. The zoom is ignored while the game is
       * boxed, so change it on that side and the picture moves just once. */
      if (own && !memcmp(zr, Z_FULL, 16)) { fixes++; out("crop on: %d\n", set_zoom(z, Z_CROP)); }
      if (!memcmp(g, own ? G_BOX : Z_FULL, 16)) {
        fixes++; out("game %s: %d\n", own ? "full" : "box", set_game(z, own ? Z_FULL : G_BOX));
      }
      if (!own && !memcmp(zr, Z_CROP, 16)) { fixes++; out("crop off: %d\n", set_zoom(z, Z_FULL)); }
    }
    if (!have) {
      if (tries >= 24 || time(NULL) < next) continue;
      int full = tries >= 15 && tries % 3 == 0; /* quick ones first */
      int e = locate(full); tries++;
      out("locate %d%s: default %#lx screens %d, %lds after start\n", e, full ? " full" : "", (unsigned long)defv, ns, (long)(time(NULL) - up));
      if (e) {
        next = time(NULL) + (tries < 15 ? 1 : 10);
        if (tries == 24) say("Home screen letterbox could not be set. Games are still letterboxed.");
        continue;
      }
      if (!ours()) break;
      have = 1; lost = 0;
      out("screens switched: %d\n", apply_ui());
      say("auto on: games and home screen letterboxed");
      continue;
    }
    if (tick % (time(NULL) - up < 60 ? 4 : 12) == 0) rescan(); /* more often while it is still starting */
    int n = apply_ui();
    if (n > 0) out("switched %d more\n", n);
    if (n < 0 && ++lost >= 8) { out("viewport moved, searching again\n"); undo_ui(); have = 0; next = time(NULL) + 5; }
    if (n >= 0) lost = 0;
  }
  int e = have ? undo_ui() : 0; uint64_t z = zoom_obj(); float g[4];
  if (z && !rd(z + 0x30, g, 16) && !memcmp(g, G_BOX, 16)) e |= set_game(z, Z_FULL);
  if (z && !rd(z + 0x40, g, 16) && !memcmp(g, Z_CROP, 16)) e |= set_zoom(z, Z_FULL);
  out("auto stopped, undo %d\n", e);
  return e;
}

int main(void) {
  t0 = time(NULL);
  lf = fopen(LOG_PATH, "a");
  out("--- aspect43\n");
  if ((kernel_get_fw_version() & 0xffff0000u) != 0x13420000u) { say("aspect43: wrong firmware"); return 1; }
  if (find_pid()) { say("aspect43: SceShellUI not found"); return 1; }
  return resident();
}
