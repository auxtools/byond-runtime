/*
 * Copyright (c) 2026, Greytide Worldwide
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Adapted from dmfast's hubsock test host. A 32-bit program that links
 * libbyond.so, loads byond-speedups, and drives BYOND's socket library and
 * its link code directly, the way a stale player connection and a hub
 * connection would. run_hub_socket_test.sh builds and runs it.
 *
 * usage: host <libbyond_speedups.so> <scenario>
 *
 * Prints "init: <result>", one "<scenario>: <result>" line and
 * "stats: <stats>", all on stderr (libbyond takes over stdout). The exit code
 * means nothing: libbyond ends the process through its own exit handler.
 *
 *   overwrite    A hub connect is pending on number N. A player connection
 *                still holding N registers its own callback on it. Then the
 *                hub accepts.
 *   unregister   The same, but the player connection unregisters N (mode 0).
 *   normal       A connect completes, its callback registers a read callback,
 *                and that one runs for a read.
 *   timer        A link's 60 second connect timeout runs while it remembers
 *                N, which is now another client's open socket.
 *   timer-other  The same, but N is a pending connect of a different link.
 *   timer-own    The same, but N is this link's own pending connect.
 *   kill, kill-other, kill-own
 *                The same three, through the "kill this link" function.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef void (*sockcb)(long, unsigned char, void *);
typedef void (*donecb)(long, void *);
typedef const char *(*byond_fn)(int, const char **);

extern char socklib[];
void reg(void *t, long fd, unsigned char mode, const char *name, sockcb cb, void *data)
	__asm__("_ZN9SocketLib22RegisterSocketCallbackElhPKcPFvlhPvES2_");
int open_client(void *t, struct sockaddr_in *a, const char *name, donecb done, void *data, donecb pre)
	__asm__("_ZN9SocketLib16OpenClientSocketEP11sockaddr_inPKcPFvlPvES4_S6_");
void wait_io(void *t, long us, unsigned char f) __asm__("_ZN9SocketLib15WaitForSocketIOElh");

static int connect_done_ran, player_ran, connect_fd = -2;
static byond_fn stats;

static void on_connect(long fd, void *data) {
	(void)data;
	connect_done_ran = 1;
	connect_fd = (int)fd;
}
static void on_player(long fd, unsigned char mode, void *data) {
	(void)fd;
	(void)mode;
	(void)data;
	player_ran = 1;
}
static void on_conn_read(long fd, unsigned char mode, void *data) {
	(void)data;
	if (mode & 1) {
		char b[8];
		(void)!read(fd, b, sizeof b);
		player_ran = 1;
	}
}
static void on_connect_register(long fd, void *data) {
	on_connect(fd, data);
	if (fd != -1) reg(socklib, fd, 1, NULL, on_conn_read, NULL);
}

static struct sockaddr_in addr;
static int listener(int backlog) {
	int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(l, (struct sockaddr *)&addr, sizeof addr) || listen(l, backlog)) return -1;
	socklen_t n = sizeof addr;
	getsockname(l, (struct sockaddr *)&addr, &n);
	return l;
}
/* a full accept queue keeps the next connect pending: its SYN is dropped */
static int stalled_listener(void) {
	int l = listener(0);
	if (l < 0) return -1;
	for (int i = 0; i < 8; i++) {
		int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
		connect(c, (struct sockaddr *)&addr, sizeof addr);
		usleep(50000);
		struct pollfd p = {c, POLLOUT, 0};
		if (poll(&p, 1, 0) == 0) return l;
	}
	return -1;
}
static int accepted = -1;
static void drain(int l) {
	int a;
	while ((a = accept4(l, NULL, NULL, SOCK_NONBLOCK)) >= 0) accepted = a;
}

/* `pat` with zero bytes in `wild` matching anything; must match exactly once in libbyond's code */
static void *find_once(const unsigned char *pat, const unsigned char *wild, size_t len) {
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	void *hit = NULL;
	int found = 0;
	while (f && fgets(line, sizeof line, f)) {
		unsigned long lo, hi;
		char perm[8];
		if (!strstr(line, "libbyond.so") || sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) != 3 || perm[2] != 'x') continue;
		for (unsigned char *p = (unsigned char *)lo; p + len <= (unsigned char *)hi; p++) {
			size_t i = 0;
			while (i < len && (!wild[i] || p[i] == pat[i])) i++;
			if (i < len) continue;
			hit = p;
			found++;
		}
	}
	if (f) fclose(f);
	return found == 1 ? hit : NULL;
}

/* the connect timeout callback: sub esp,14h ; push 3 ; push [esp+1Ch] ; call link_close ; add esp,1Ch ; ret */
static void *find_timer_cb(void) {
	static const unsigned char pat[] = {0x83, 0xEC, 0x14, 0x6A, 0x03, 0xFF, 0x74, 0x24, 0x1C, 0xE8, 0, 0, 0, 0, 0x83, 0xC4, 0x1C, 0xC3};
	static const unsigned char wild[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1};
	return find_once(pat, wild, sizeof pat);
}

/* link_kill(link, reason): push esi ; push ebx ; sub esp,10h ; mov ebx,[esp+1Ch] ; mov esi,[esp+20h] ;
 * lea eax,[ebx+58h] ; push eax ; call GlobalTimer::Abort ; mov eax,[ebx+8] ; add esp,10h ; cmp eax,-1 ; je */
static void *find_link_kill(void) {
	static const unsigned char pat[] = {0x56, 0x53, 0x83, 0xEC, 0x10, 0x8B, 0x5C, 0x24, 0x1C, 0x8B, 0x74, 0x24, 0x20, 0x8D, 0x43,
		0x58, 0x50, 0xE8, 0, 0, 0, 0, 0x8B, 0x43, 0x08, 0x83, 0xC4, 0x10, 0x83, 0xF8, 0xFF, 0x74};
	static const unsigned char wild[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
	return find_once(pat, wild, sizeof pat);
}

/* a link as far as link_close and link_kill read it */
static int *fake_link(int connecting_fd) {
	int *l = calloc(0x600 / 4, 4);
	l[2] = -1;                   /* +0x08 main socket */
	((unsigned char *)l)[6] = 2; /* +0x06 already closed: link_close stops before its virtual call */
	l[0x18] = -1;                /* +0x60 timer slot (GlobalTimer at +0x58): none */
	l[0x14b] = -1;               /* +0x52c name lookup */
	l[0x14c] = connecting_fd;    /* +0x530 the connecting socket */
	return l;
}

static int fd_open(int fd) { return fcntl(fd, F_GETFD) != -1; }

static int report(const char *fmt, const char *sc, const char *what) {
	fprintf(stderr, fmt, sc, what);
	fprintf(stderr, "stats: %s\n", stats(0, NULL));
	return 0;
}

static int connects(const char *sc) {
	int unregister = !strcmp(sc, "unregister"), normal = !strcmp(sc, "normal");
	int l = normal ? listener(5) : stalled_listener();
	if (l < 0) return report("%s: setup failed (%s)\n", sc, "listener");
	int n = open_client(socklib, &addr, "hub", normal ? on_connect_register : on_connect, NULL, NULL);
	if (n < 0) return report("%s: setup failed (%s)\n", sc, "connect not pending");
	/* the stale player connection, re-registering its number as it does after every send */
	if (!normal) reg(socklib, n, unregister ? 0 : 3, NULL, on_player, NULL);
	for (int i = 0; i < 40 && !connect_done_ran && !player_ran; i++) {
		drain(l); /* room in the queue, so the connect's next SYN gets through */
		wait_io(socklib, 250000, 0);
	}
	if (normal) {
		if (connect_done_ran && connect_fd >= 0) {
			drain(l);
			if (accepted >= 0) (void)!write(accepted, "x", 1);
			for (int i = 0; i < 8 && !player_ran; i++) wait_io(socklib, 100000, 0);
		}
		return report("%s: %s\n", sc,
			!connect_done_ran ? "connect callback did not run"
			: player_ran      ? "connect callback ran, read callback ran"
			                  : "connect callback ran, read callback did not run");
	}
	return report("%s: %s\n", sc,
		connect_done_ran ? (player_ran ? "both callbacks ran" : "connect callback ran")
		: player_ran     ? "player callback took the connect"
		                 : "nothing ran");
}

static int closes(const char *sc) {
	int kill = !strncmp(sc, "kill", 4);
	const char *who = strchr(sc, '-') ? strchr(sc, '-') + 1 : "";
	void *target = kill ? find_link_kill() : find_timer_cb();
	if (!target) return report("%s: setup failed (%s)\n", sc, "function not found once");
	int fd, *link;
	if (*who) {
		int l = stalled_listener();
		if (l < 0) return report("%s: setup failed (%s)\n", sc, "listener");
		/* own: this link's connect; other: a second link's, with this link remembering its number */
		int *owner = fake_link(-1);
		fd = open_client(socklib, &addr, "hub", on_connect, owner, NULL);
		if (fd < 0) return report("%s: setup failed (%s)\n", sc, "connect not pending");
		link = !strcmp(who, "own") ? owner : fake_link(-1);
		link[0x14c] = fd;
	} else {
		int sv[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return report("%s: setup failed (%s)\n", sc, "socketpair");
		fd = sv[0];
		/* another client's open socket on that number; the link's copy is stale */
		reg(socklib, fd, 1, NULL, on_conn_read, NULL);
		link = fake_link(fd);
	}
	if (kill)
		((void (*)(void *, int))target)(link, 3);
	else
		((void (*)(void *))target)(link);
	return report("%s: %s\n", sc, fd_open(fd) ? "still open" : "closed");
}

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s <libbyond_speedups.so> <scenario>\n", argv[0]);
		return 2;
	}
	void *speedups = dlopen(argv[1], RTLD_NOW);
	byond_fn init = speedups ? (byond_fn)dlsym(speedups, "byond_speedups_init") : NULL;
	stats = speedups ? (byond_fn)dlsym(speedups, "byond_speedups_stats") : NULL;
	if (!init || !stats) {
		fprintf(stderr, "init: could not load %s: %s\n", argv[1], dlerror());
		return 2;
	}
	fprintf(stderr, "init: %s\n", init(0, NULL));
	const char *sc = argv[2];
	if (!strcmp(sc, "overwrite") || !strcmp(sc, "unregister") || !strcmp(sc, "normal")) return connects(sc);
	if (!strncmp(sc, "timer", 5) || !strncmp(sc, "kill", 4)) return closes(sc);
	fprintf(stderr, "%s: unknown scenario\n", sc);
	return 2;
}
