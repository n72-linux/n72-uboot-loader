/* SPDX-License-Identifier: MIT */
/*
 * n72-mkimg - on iOS 4.2.1 (armv6): create the file that Linux uses as its
 * disk.
 *
 *   n72-mkimg /private/var/linux.img MEBIBYTES
 *
 * The file is laid out in one piece if the volume has room for that, and
 * every 4096-byte block is written once, beginning with "N72IMGBK", its
 * own number, the number of blocks and a random value. Linux finds the
 * file's extents in the HFS+ catalogue and checks these marks before it
 * writes anything: a wrong extent shows up as a block that does not name
 * itself.
 *
 * Freestanding (no SDK): see ../../../../ios-tc/README.md.
 */
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef long long off_t64;

int open(const char *, int, ...);
int close(int);
long read(int, void *, unsigned long);
long write(int, const void *, unsigned long);
int fcntl(int, int, ...);
int fsync(int);
int unlink(const char *);
void sync(void);
int printf(const char *, ...);
int atoi(const char *);
void *memset(void *, int, unsigned long);
void *memcpy(void *, const void *, unsigned long);
char *strerror(int);
int *__error(void);
void exit(int);

#define O_WRONLY	0x0001
#define O_CREAT		0x0200
#define O_EXCL		0x0800
#define F_PREALLOCATE	42
#define F_FULLFSYNC	51
#define F_ALLOCATECONTIG 0x2
#define F_ALLOCATEALL	0x4
#define F_PEOFPOSMODE	3

struct fstore {
	uint32_t fst_flags;
	int fst_posmode;
	off_t64 fst_offset;
	off_t64 fst_length;
	off_t64 fst_bytesalloc;
};

struct fresh {
	char magic[8];
	uint32_t index, total;
	uint64_t nonce;
};

#define BLK	4096
#define CHUNK	256			/* blocks per write: 1 MiB */

static unsigned char buf[BLK * CHUNK];

int main(int argc, char **argv)
{
	struct fstore fs;
	struct fresh f;
	uint64_t nonce = 0;
	uint32_t total, k, i;
	int fd, mib, rnd;

	if (argc != 3 || (mib = atoi(argv[2])) < 16) {
		printf("usage: n72-mkimg FILE MEBIBYTES (at least 16)\n");
		return 2;
	}
	total = (uint32_t)mib * (1048576 / BLK);

	rnd = open("/dev/urandom", 0);
	if (rnd < 0 || read(rnd, &nonce, 8) != 8 || !nonce)
		nonce = 0x4e37324c494e5558ull ^ total;
	if (rnd >= 0)
		close(rnd);

	fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0) {
		printf("%s: %s (it must not exist yet)\n", argv[1], strerror(*__error()));
		return 1;
	}
	memset(&fs, 0, sizeof(fs));
	fs.fst_flags = F_ALLOCATECONTIG | F_ALLOCATEALL;
	fs.fst_posmode = F_PEOFPOSMODE;
	fs.fst_length = (off_t64)total * BLK;
	if (fcntl(fd, F_PREALLOCATE, &fs) < 0) {
		printf("no room for one piece (%s): taking what there is\n", strerror(*__error()));
		fs.fst_flags = F_ALLOCATEALL;
		if (fcntl(fd, F_PREALLOCATE, &fs) < 0) {
			printf("no room for %d MiB: %s\n", mib, strerror(*__error()));
			close(fd);
			unlink(argv[1]);
			return 1;
		}
	} else {
		printf("laid out in one piece\n");
	}

	memcpy(f.magic, "N72IMGBK", 8);
	f.total = total;
	f.nonce = nonce;
	for (k = 0; k < total; k += CHUNK) {
		memset(buf, 0, sizeof(buf));
		for (i = 0; i < CHUNK; i++) {
			f.index = k + i;
			memcpy(buf + i * BLK, &f, sizeof(f));
		}
		if (write(fd, buf, sizeof(buf)) != (long)sizeof(buf)) {
			printf("write at %u MiB: %s\n", k / CHUNK, strerror(*__error()));
			close(fd);
			unlink(argv[1]);
			return 1;
		}
		if (!(k % (CHUNK * 64)))
			printf("%u of %d MiB\n", k / CHUNK, mib);
	}
	if (fsync(fd) < 0 || fcntl(fd, F_FULLFSYNC, 0) < 0)
		printf("sync: %s\n", strerror(*__error()));
	close(fd);
	sync();
	printf("%s: %d MiB written\n", argv[1], mib);
	return 0;
}
