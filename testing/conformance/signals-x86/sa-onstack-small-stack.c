// RUN: %cc %s -pthread -o %t && %runner %t
//
// Delivering an SA_ONSTACK signal to a thread running on a small stack must
// never spill a signal frame onto the interrupted stack. A runtime that runs
// translated code on the guest's hardware rsp while virtualizing guest
// sigaltstack(2) must keep a host alternate signal stack and install its own
// catcher with SA_ONSTACK; otherwise the kernel builds its host rt_sigframe
// directly on the guest's rsp and corrupts memory below it (such as adjacent
// heap objects below Go's 2 KiB goroutine stacks).
//
// Probes a fork() child, the main thread, and a pthread_create worker by
// switching rsp to 240 bytes above a 3840-byte 0xAA canary, taking SIGUSR1 on
// a guest sigaltstack, and verifying zero canary bytes were modified.

#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BUF_SIZE 4096
#define CANARY_SIZE (BUF_SIZE - 256)
#define SP_OFFSET 4080
#define CANARY_BYTE 0xAA

static struct {
    uintptr_t alt_lo;
    uintptr_t alt_hi;
    int ready;
    int done;
    int on_altstack;
} g;

static void on_sigusr1(int sig, siginfo_t *info, void *ucontext) {
    (void) sig;
    (void) info;
    (void) ucontext;

    volatile int local = 0;
    uintptr_t addr = (uintptr_t) &local;
    if (addr >= g.alt_lo && addr < g.alt_hi) {
        __atomic_store_n(&g.on_altstack, 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g.done, 1, __ATOMIC_RELEASE);
}

static void spin_on_stack(uintptr_t sp, int *ready, int *done) {
    __asm__ volatile(
        "mov %%rsp, %%r11\n\t"
        "mov %[sp], %%rsp\n\t"
        "movl $1, (%[ready])\n\t"
        "1:\n\t"
        "cmpl $0, (%[done])\n\t"
        "jne 2f\n\t"
        "pause\n\t"
        "jmp 1b\n\t"
        "2:\n\t"
        "mov %%r11, %%rsp\n\t"
        :
        : [sp] "r"(sp), [ready] "r"(ready), [done] "r"(done)
        : "r11", "cc", "memory");
}

static void *sender_main(void *arg) {
    pthread_t target = *(pthread_t *) arg;
    struct timespec interval = {0, 1000 * 1000}; // 1 ms

    while (!__atomic_load_n(&g.ready, __ATOMIC_ACQUIRE)) {
        nanosleep(&interval, NULL);
    }
    while (!__atomic_load_n(&g.done, __ATOMIC_ACQUIRE)) {
        (void) pthread_kill(target, SIGUSR1);
        nanosleep(&interval, NULL);
    }
    return NULL;
}

static int fail_errno(const char *label, const char *op, int err) {
    fprintf(stderr, "%s: %s: %s\n", label, op, strerror(err));
    return 1;
}

static int run_probe(const char *label) {
    long sigstksz = SIGSTKSZ;
    size_t alt_size = sigstksz > 32 * 1024 ? (size_t) sigstksz : 32 * 1024;
    unsigned char *buf = mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *alt_buf = mmap(NULL, alt_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED || alt_buf == MAP_FAILED) return fail_errno(label, "mmap", errno);

    memset(buf, CANARY_BYTE, CANARY_SIZE);
    memset(buf + CANARY_SIZE, 0, BUF_SIZE - CANARY_SIZE);

    memset(&g, 0, sizeof g);
    g.alt_lo = (uintptr_t) alt_buf;
    g.alt_hi = g.alt_lo + alt_size;

    stack_t ss = { .ss_sp = alt_buf, .ss_size = alt_size };
    if (sigaltstack(&ss, NULL) != 0) return fail_errno(label, "sigaltstack", errno);

    struct sigaction sa = {0};
    sa.sa_sigaction = on_sigusr1;
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return fail_errno(label, "sigaction", errno);

    pthread_t self = pthread_self(), sender;
    int perr = pthread_create(&sender, NULL, sender_main, &self);
    if (perr != 0) return fail_errno(label, "pthread_create(sender)", perr);

    spin_on_stack((uintptr_t) (buf + SP_OFFSET), &g.ready, &g.done);
    pthread_join(sender, NULL);

    struct sigaction ign = {0};
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    (void) sigaction(SIGUSR1, &ign, NULL);

    stack_t dis = { .ss_flags = SS_DISABLE };
    (void) sigaltstack(&dis, NULL);
    (void) munmap(alt_buf, alt_size);

    int on_alt = __atomic_load_n(&g.on_altstack, __ATOMIC_ACQUIRE);
    size_t modified = 0, first_off = 0, last_off = 0;
    for (size_t i = 0; i < CANARY_SIZE; i++) {
        if (buf[i] != CANARY_BYTE) {
            if (modified == 0) first_off = i;
            last_off = i;
            modified++;
        }
    }
    (void) munmap(buf, BUF_SIZE);

    if (on_alt != 1) {
        fprintf(stderr, "%s: handler did not execute on guest altstack\n", label);
        return 1;
    }
    if (modified != 0) {
        fprintf(stderr, "%s: %zu/%d canary bytes corrupted (offsets %zu..%zu, sp=%d)\n",
            label, modified, CANARY_SIZE, first_off, last_off, SP_OFFSET);
        return 1;
    }
    return 0;
}

static void *worker_main(void *arg) {
    *(int *) arg = run_probe("worker");
    return NULL;
}

int main(void) {
    alarm(15);

    // Fork while single-threaded so the child cannot inherit held host
    // pthread or allocator locks.
    pid_t pid = fork();
    if (pid < 0) return fail_errno("parent", "fork", errno);
    if (pid == 0) {
        alarm(10);
        int rc = run_probe("fork-child");
        fflush(stderr);
        _exit(rc);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return fail_errno("parent", "waitpid", errno);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "fork-child failed (status=0x%x)\n", status);
        return 2;
    }

    if (run_probe("main") != 0) return 3;

    int worker_rc = 1;
    pthread_t worker;
    int perr = pthread_create(&worker, NULL, worker_main, &worker_rc);
    if (perr != 0) return fail_errno("worker", "pthread_create", perr);
    pthread_join(worker, NULL);
    return worker_rc != 0 ? 4 : 0;
}
