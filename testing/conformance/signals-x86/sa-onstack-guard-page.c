// RUN: %cc %s -pthread -o %t && %runner %t
//
// Delivering concurrent SA_ONSTACK signals to a thread whose stack pointer
// sits 256 bytes above a PROT_NONE guard page must never touch the guard page.
// Without a per-thread host alternate stack, SA_ONSTACK, and full signal
// masking on the runtime's own catcher, any host signal frame built on guest
// rsp faults immediately in the guard page with SIGSEGV.
//
// Drives concurrent SIGUSR1 and SIGUSR2 bursts from two sender threads on a
// fork()+execv() child (both main and worker threads after execve image
// replacement), then on the parent's main and pthread_create worker threads.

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

#define TARGET_SIGNALS 25
#define SP_GUARD_MARGIN 256

static struct {
    uintptr_t alt_lo;
    uintptr_t alt_hi;
    int ready;
    int done;
    int usr1_count;
    int usr2_count;
    int in_usr1;
    int in_usr2;
    int off_altstack;
    int reentered;
    int corrupted;
} g;

struct sender_args {
    pthread_t target;
    int sig;
};

static void on_signal(int sig, siginfo_t *info, void *ucontext) {
    (void) info;
    (void) ucontext;

    volatile uint64_t canary = 0x1122334455667788ULL ^ (uint64_t) sig;
    uintptr_t addr = (uintptr_t) &canary;
    if (addr < g.alt_lo || addr >= g.alt_hi) {
        __atomic_fetch_add(&g.off_altstack, 1, __ATOMIC_RELAXED);
    }

    int *in_flag = (sig == SIGUSR1) ? &g.in_usr1 : &g.in_usr2;
    if (__atomic_exchange_n(in_flag, 1, __ATOMIC_ACQ_REL) != 0) {
        __atomic_fetch_add(&g.reentered, 1, __ATOMIC_RELAXED);
    }

    // Brief work window so the other signal can race with this handler.
    for (volatile int i = 0; i < 64; i++) {
    }

    if (canary != (0x1122334455667788ULL ^ (uint64_t) sig)) {
        __atomic_fetch_add(&g.corrupted, 1, __ATOMIC_RELAXED);
    }

    int c1, c2;
    if (sig == SIGUSR1) {
        c1 = __atomic_add_fetch(&g.usr1_count, 1, __ATOMIC_RELAXED);
        c2 = __atomic_load_n(&g.usr2_count, __ATOMIC_RELAXED);
    } else {
        c2 = __atomic_add_fetch(&g.usr2_count, 1, __ATOMIC_RELAXED);
        c1 = __atomic_load_n(&g.usr1_count, __ATOMIC_RELAXED);
    }

    __atomic_store_n(in_flag, 0, __ATOMIC_RELEASE);

    if (c1 >= TARGET_SIGNALS && c2 >= TARGET_SIGNALS) {
        __atomic_store_n(&g.done, 1, __ATOMIC_RELEASE);
    }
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
    struct sender_args *sa = arg;
    struct timespec interval = {0, 200 * 1000}; // 200 us

    while (!__atomic_load_n(&g.ready, __ATOMIC_ACQUIRE)) {
        nanosleep(&interval, NULL);
    }
    while (!__atomic_load_n(&g.done, __ATOMIC_ACQUIRE)) {
        (void) pthread_kill(sa->target, sa->sig);
        nanosleep(&interval, NULL);
    }
    return NULL;
}

static int fail_errno(const char *label, const char *op, int err) {
    fprintf(stderr, "%s: %s: %s\n", label, op, strerror(err));
    return 1;
}

static int run_probe(const char *label) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0 || ps < SP_GUARD_MARGIN) {
        fprintf(stderr, "%s: invalid page size %ld\n", label, ps);
        return 1;
    }
    size_t page_size = (size_t) ps;
    size_t region_size = 2 * page_size;
    long sigstksz = SIGSTKSZ;
    size_t alt_size = sigstksz > 64 * 1024 ? (size_t) sigstksz : 64 * 1024;

    char *region = mmap(NULL, region_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *alt_buf = mmap(NULL, alt_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED || alt_buf == MAP_FAILED) return fail_errno(label, "mmap", errno);
    if (mprotect(region, page_size, PROT_NONE) != 0) return fail_errno(label, "mprotect", errno);

    memset(&g, 0, sizeof g);
    g.alt_lo = (uintptr_t) alt_buf;
    g.alt_hi = g.alt_lo + alt_size;

    stack_t ss = { .ss_sp = alt_buf, .ss_size = alt_size };
    if (sigaltstack(&ss, NULL) != 0) return fail_errno(label, "sigaltstack", errno);

    struct sigaction sa = {0};
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0 || sigaction(SIGUSR2, &sa, NULL) != 0) {
        return fail_errno(label, "sigaction", errno);
    }

    struct sender_args sargs1 = { .target = pthread_self(), .sig = SIGUSR1 };
    struct sender_args sargs2 = { .target = pthread_self(), .sig = SIGUSR2 };
    pthread_t sender1, sender2;
    int perr = pthread_create(&sender1, NULL, sender_main, &sargs1);
    if (perr != 0) return fail_errno(label, "pthread_create(sender1)", perr);
    perr = pthread_create(&sender2, NULL, sender_main, &sargs2);
    if (perr != 0) {
        __atomic_store_n(&g.done, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g.ready, 1, __ATOMIC_RELEASE);
        pthread_join(sender1, NULL);
        return fail_errno(label, "pthread_create(sender2)", perr);
    }

    spin_on_stack((uintptr_t) (region + page_size + SP_GUARD_MARGIN), &g.ready, &g.done);

    pthread_join(sender1, NULL);
    pthread_join(sender2, NULL);

    struct sigaction ign = {0};
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    (void) sigaction(SIGUSR1, &ign, NULL);
    (void) sigaction(SIGUSR2, &ign, NULL);

    stack_t dis = { .ss_flags = SS_DISABLE };
    (void) sigaltstack(&dis, NULL);
    (void) munmap(alt_buf, alt_size);
    (void) munmap(region, region_size);

    int c1 = __atomic_load_n(&g.usr1_count, __ATOMIC_ACQUIRE);
    int c2 = __atomic_load_n(&g.usr2_count, __ATOMIC_ACQUIRE);
    int off_alt = __atomic_load_n(&g.off_altstack, __ATOMIC_ACQUIRE);
    int reentered = __atomic_load_n(&g.reentered, __ATOMIC_ACQUIRE);
    int corrupted = __atomic_load_n(&g.corrupted, __ATOMIC_ACQUIRE);

    if (c1 < TARGET_SIGNALS || c2 < TARGET_SIGNALS) {
        fprintf(stderr, "%s: insufficient signals (usr1=%d, usr2=%d, want>=%d)\n",
            label, c1, c2, TARGET_SIGNALS);
        return 1;
    }
    if (off_alt != 0) {
        fprintf(stderr, "%s: %d handler invocation(s) ran off guest altstack\n", label, off_alt);
        return 1;
    }
    if (reentered != 0) {
        fprintf(stderr, "%s: %d same-signal re-entrancy violation(s)\n", label, reentered);
        return 1;
    }
    if (corrupted != 0) {
        fprintf(stderr, "%s: %d handler frame corruption(s) detected\n", label, corrupted);
        return 1;
    }
    return 0;
}

struct worker_ctx {
    const char *label;
    int rc;
};

static void *worker_main(void *arg) {
    struct worker_ctx *ctx = arg;
    ctx->rc = run_probe(ctx->label);
    return NULL;
}

static int run_main_and_worker(const char *main_label, const char *worker_label) {
    if (run_probe(main_label) != 0) return 1;

    struct worker_ctx ctx = { .label = worker_label, .rc = 1 };
    pthread_t worker;
    int perr = pthread_create(&worker, NULL, worker_main, &ctx);
    if (perr != 0) return fail_errno(worker_label, "pthread_create", perr);
    pthread_join(worker, NULL);
    return ctx.rc != 0 ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        alarm(10);
        return run_main_and_worker("exec-main", "exec-worker");
    }

    alarm(15);

    // Fork while single-threaded so the child cannot inherit held host
    // pthread or allocator locks.
    pid_t pid = fork();
    if (pid < 0) return fail_errno("parent", "fork", errno);
    if (pid == 0) {
        char *args[] = {argv[0], (char *) "child", NULL};
        execv(argv[0], args);
        perror("execv");
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return fail_errno("parent", "waitpid", errno);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "exec-child failed (status=0x%x)\n", status);
        return 3;
    }

    return run_main_and_worker("main", "worker");
}
