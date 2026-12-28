// Build a universal macOS binary (Intel + Apple Silicon) with OpenSSL:
// clang -std=c11 -O2 -Wall -Wextra -mmacosx-version-min=14.0 -arch arm64
// (repeat with -arch x86_64 and combine the two binaries with lipo)
//   -I/opt/homebrew/opt/openssl@3/include nbt-enet.c
//   /opt/homebrew/opt/openssl@3/lib/libcrypto.a
//   -framework SystemConfiguration -framework CoreFoundation -o nbt-enet
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <poll.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

enum { ident_port = 6811, vin_length = 17 };
static const unsigned char ident_request[] = {0, 0, 0, 0, 0, 0x11};

struct endpoint {
    struct sockaddr_in target;
    struct in_addr local;
    unsigned ifindex;
    char name[IF_NAMESIZE];
    bool broadcast;
};

struct gateway {
    struct in_addr ip;
    unsigned ifindex;
    char vin[vin_length + 1];
};

static int open_ssh(const struct gateway *gateway);

static void usage(void) {
    puts("Поиск шлюза BMW через ENET (HSFZ)\n"
         "  nbt-enet                    Автопоиск → Enter на машине → открыть SSH\n"
         "  nbt-enet --scan             Поиск на активных Ethernet-адаптерах\n"
         "  nbt-enet --interface en5    Поиск на выбранном интерфейсе\n"
         "  nbt-enet IP                 Открыть SSH через выбранный шлюз\n"
         "  nbt-enet --open IP          Открыть SSH через выбранный шлюз\n"
         "  nbt-enet --check-ssh IP     Проверить вход на головной блок по своему паролю");
}

static bool single_ipv4(const char *text, struct in_addr *ip) {
    return inet_pton(AF_INET, text, ip) == 1 && ip->s_addr != INADDR_ANY &&
           !IN_MULTICAST(ntohl(ip->s_addr)) && ip->s_addr != INADDR_BROADCAST;
}

static int check_ssh(char *host) {
    struct in_addr ip;
    if (!single_ipv4(host, &ip)) {
        fputs("Введите IPv4 головного блока.\n", stderr); return 2;
    }
    char user[128];
    fputs("Логин SSH: ", stderr);
    if (!fgets(user, sizeof(user), stdin)) return 2;
    size_t len = strcspn(user, "\r\n");
    if (len == 0 || len == sizeof(user) - 1) {
        fputs("Введите имя пользователя SSH.\n", stderr); return 2;
    }
    user[len] = '\0';
    for (size_t i = 0; i < len; i++) {
        if (iscntrl((unsigned char)user[i]) || isspace((unsigned char)user[i])) {
            fputs("Имя пользователя содержит пробел или управляющий символ.\n", stderr); return 2;
        }
    }
    // Let OpenSSH handle host key verification and password entry on the controlling terminal.
    // The remote login shell exits immediately without changing the head unit.
    char *args[] = {"/usr/bin/ssh", "-F", "/dev/null", "-T", "-n",
                    "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
                    "-o", "StrictHostKeyChecking=ask", "-o", "ConnectTimeout=6",
                    "-o", "ServerAliveInterval=6", "-o", "ServerAliveCountMax=1",
                    "-l", user, "--", host, "exit 0", NULL};
    pid_t pid;
    int error = posix_spawn(&pid, args[0], NULL, NULL, args, environ);
    if (error) { fprintf(stderr, "OpenSSH: %s\n", strerror(error)); return 2; }
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("waitpid"); return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fputs("Проверка SSH не завершилась успешно. Сообщение OpenSSH приведено выше.\n", stderr);
        return 1;
    }
    printf("Вход по SSH подтверждён: %s@%s\n", user, host);
    return 0;
}

static struct sockaddr_in address(struct in_addr ip, uint16_t port) {
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_addr = ip;
    addr.sin_port = htons(port);
    return addr;
}

static bool is_ethernet(CFArrayRef list, const char *name) {
    for (CFIndex i = 0; list && i < CFArrayGetCount(list); i++) {
        SCNetworkInterfaceRef iface = CFArrayGetValueAtIndex(list, i);
        CFStringRef type = SCNetworkInterfaceGetInterfaceType(iface);
        CFStringRef bsd = SCNetworkInterfaceGetBSDName(iface);
        char actual[IF_NAMESIZE];
        if (type && CFEqual(type, kSCNetworkInterfaceTypeEthernet) && bsd &&
            CFStringGetCString(bsd, actual, sizeof(actual), kCFStringEncodingUTF8) &&
            strcmp(name, actual) == 0) return true;
    }
    return false;
}

static int find_endpoints(const char *requested, struct endpoint **result) {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) < 0) { perror("getifaddrs"); return -1; }
    CFArrayRef hardware = requested ? NULL : SCNetworkInterfaceCopyAll();
    int capacity = 0;
    for (struct ifaddrs *p = interfaces; p; p = p->ifa_next) capacity++;
    struct endpoint *items = calloc((size_t)capacity + 1, sizeof(*items));
    int count = 0;
    if (!items) { perror("calloc"); count = -1; }
    for (struct ifaddrs *p = interfaces; items && p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !p->ifa_netmask) continue;
        const unsigned needed = IFF_UP | IFF_RUNNING | IFF_BROADCAST;
        if ((p->ifa_flags & needed) != needed || (p->ifa_flags & IFF_LOOPBACK)) continue;
        if (requested ? strcmp(requested, p->ifa_name) != 0 : !is_ethernet(hardware, p->ifa_name)) continue;
        struct in_addr local = ((struct sockaddr_in *)p->ifa_addr)->sin_addr;
        uint32_t mask = ((struct sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr;
        if (ntohl(~mask) < 3) continue;  // /31 and /32 have no subnet broadcast.
        unsigned index = if_nametoindex(p->ifa_name);
        if (!index) continue;
        struct endpoint *entry = &items[count++];
        entry->target = address((struct in_addr){.s_addr = local.s_addr | ~mask}, ident_port);
        entry->local = local;
        entry->ifindex = index;
        entry->broadcast = true;
        strlcpy(entry->name, p->ifa_name, sizeof(entry->name));
    }
    if (hardware) CFRelease(hardware);
    freeifaddrs(interfaces);
    *result = items;
    return count;
}

// Recognize a gateway even if the gateway has no VIN available.
static bool parse_ident(const unsigned char *buf, size_t size, char vin[vin_length + 1]) {
    vin[0] = 0;
    if (size < 15 || buf[4] != 0 || buf[5] != 0x11) return false;
    uint32_t payload;
    memcpy(&payload, buf, sizeof(payload));
    if (ntohl(payload) != size - 6 || memcmp(buf + 6, "DIAGADR", 7) != 0 ||
        !isxdigit(buf[13]) || !isxdigit(buf[14])) return false;
    for (size_t i = 15; i + 6 + vin_length <= size; i++) {
        if (memcmp(buf + i, "BMWVIN", 6) != 0) continue;
        const char *allowed = "0123456789ABCDEFGHJKLMNPRSTUVWXYZ";
        const unsigned char *value = buf + i + 6;
        for (size_t j = 0; j < vin_length; j++) {
            if (value[j] == 0 || !strchr(allowed, value[j])) return true;
        }
        memcpy(vin, value, vin_length);
        vin[vin_length] = 0;
        return true;
    }
    return true;
}

static int open_endpoint(const struct endpoint *endpoint) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) goto fail;
    if (endpoint->broadcast) {
        int yes = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes)) < 0 ||
            setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &endpoint->ifindex, sizeof(endpoint->ifindex)) < 0)
            goto fail;
        struct sockaddr_in local = address(endpoint->local, 0);
        if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) goto fail;
    }
    return fd;
fail:
    perror(endpoint->name);
    if (fd >= 0) close(fd);
    return -1;
}

static int64_t millis(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int select_gateway(const struct gateway *found, size_t count, struct gateway *selected,
                          bool confirm_selection) {
    if (count == 1 && !confirm_selection) {
        *selected = found[0];
        return 0;
    }
    if (!isatty(STDIN_FILENO)) {
        fputs("Для выбора машины запустите утилиту в Терминале.\n", stderr);
        return 2;
    }
    for (;;) {
        char input[80], *end;
        fflush(stdout);
        if (count == 1) {
            fputs("\nEnter — Unlock SSH Access для найденной машины; q — выход\n> ", stderr);
        } else {
            fputs("\nНомер машины и Enter — Unlock SSH Access (Enter — машина 1); q — выход\n> ", stderr);
        }
        if (!fgets(input, sizeof(input), stdin)) return 1;
        size_t length = strcspn(input, "\r\n");
        if (length == sizeof(input) - 1) {
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) {}
            fputs("Введите номер из списка.\n", stderr);
            continue;
        }
        input[length] = 0;
        if (!strcmp(input, "q") || !strcmp(input, "Q")) return 1;
        unsigned long choice = 1;
        if (input[0]) {
            errno = 0;
            choice = strtoul(input, &end, 10);
            if (errno || end == input || *end || choice < 1 || choice > count) {
                fputs("Введите номер из списка.\n", stderr);
                continue;
            }
        }
        *selected = found[choice - 1];
        return 0;
    }
}

static int discover(const struct endpoint *items, size_t count, struct gateway *selected,
                    bool confirm_selection) {
    struct pollfd *fds = calloc(count, sizeof(*fds));
    if (!fds) { perror("calloc"); return 2; }
    for (size_t i = 0; i < count; i++) {
        fds[i].fd = open_endpoint(&items[i]);
        fds[i].events = POLLIN;
    }
    struct gateway *found = NULL;
    size_t matches = 0;
    int status = 1;
    for (int attempt = 0; attempt < 2; attempt++) {
        size_t active = 0;
        for (size_t i = 0; i < count; i++) {
            if (fds[i].fd < 0) continue;
            if (sendto(fds[i].fd, ident_request, sizeof(ident_request), 0,
                       (const struct sockaddr *)&items[i].target, sizeof(items[i].target)) < 0) {
                perror(items[i].name);
                close(fds[i].fd);
                fds[i].fd = -1;
            } else active++;
        }
        if (!active) {
            fputs("Не удалось отправить запрос ENET. Проверьте интерфейс и доступ Терминала к локальной сети.\n", stderr);
            status = matches ? 0 : 2;
            break;
        }
        const int64_t deadline = millis() + 1200;
        int64_t remaining;
        while ((remaining = deadline - millis()) > 0) {
            int ready = poll(fds, (nfds_t)count, (int)remaining);
            if (ready == 0) break;
            if (ready < 0) {
                if (errno == EINTR) continue;
                perror("poll"); status = 2; goto done;
            }
            for (size_t i = 0; i < count; i++) {
                if (!fds[i].revents) continue;
                struct sockaddr_in source = {0};
                socklen_t len = sizeof(source);
                unsigned char buf[2048];
                ssize_t size = recvfrom(fds[i].fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_TRUNC,
                                        (struct sockaddr *)&source, &len);
                if (size < 0) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                    perror(items[i].name); close(fds[i].fd); fds[i].fd = -1;
                    continue;
                }
                if ((size_t)size > sizeof(buf) || source.sin_family != AF_INET ||
                    source.sin_port != htons(ident_port)) continue;
                if (!items[i].broadcast && source.sin_addr.s_addr != items[i].target.sin_addr.s_addr) continue;
                char vin[vin_length + 1];
                if (!parse_ident(buf, (size_t)size, vin)) continue;
                size_t j = 0;
                while (j < matches && (found[j].ip.s_addr != source.sin_addr.s_addr ||
                                       found[j].ifindex != items[i].ifindex)) j++;
                if (j == matches) {
                    struct gateway *more = realloc(found, (matches + 1) * sizeof(*found));
                    if (!more) { perror("realloc"); status = 2; goto done; }
                    found = more;
                    found[matches++] = (struct gateway){.ip = source.sin_addr, .ifindex = items[i].ifindex};
                }
                if (vin[0]) strlcpy(found[j].vin, vin, sizeof(found[j].vin));
                status = 0;
                if (!items[i].broadcast) goto done;
            }
        }
    }
done:
    for (size_t i = 0; i < matches; i++) {
        char ip[INET_ADDRSTRLEN], name[IF_NAMESIZE];
        inet_ntop(AF_INET, &found[i].ip, ip, sizeof(ip));
        printf("%zu. Шлюз ENET  %s", i + 1, ip);
        if (found[i].ifindex && if_indextoname(found[i].ifindex, name)) printf("  (%s)", name);
        printf("\nVIN        %s\n", found[i].vin[0] ? found[i].vin : "шлюз не сообщил");
    }
    if (status == 1) fputs("Ответ ENET не получен. Проверьте кабель и IPv4 шлюза.\n", stderr);
    for (size_t i = 0; i < count; i++) if (fds[i].fd >= 0) close(fds[i].fd);
    free(fds);
    if (status == 0 && selected) status = select_gateway(found, matches, selected, confirm_selection);
    free(found);
    return status;
}

static int tcp_connect(struct in_addr ip, int port, unsigned ifindex, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    if (ifindex && setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) < 0) goto fail;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto fail;
    struct sockaddr_in addr = address(ip, (uint16_t)port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 && errno != EINPROGRESS) goto fail;
    struct pollfd ready = {.fd = fd, .events = POLLOUT};
    int result = poll(&ready, 1, timeout_ms);
    if (result <= 0) { if (!result) errno = ETIMEDOUT; goto fail; }
    int error = 0;
    socklen_t len = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0) goto fail;
    if (error) { errno = error; goto fail; }
    return fd;
fail:
    {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
}

static bool transfer(int fd, void *buffer, size_t size, bool writing, int64_t deadline) {
    unsigned char *data = buffer;
    while (size) {
        int64_t left = deadline - millis();
        if (left <= 0) { errno = ETIMEDOUT; return false; }
        struct pollfd p = {.fd = fd, .events = writing ? POLLOUT : POLLIN};
        int ready = poll(&p, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) { if (!ready) errno = ETIMEDOUT; return false; }
        ssize_t n = writing ? send(fd, data, size, 0) : recv(fd, data, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) { if (!n) errno = ECONNRESET; return false; }
        data += n;
        size -= (size_t)n;
    }
    return true;
}

static bool send_frame(int fd, uint16_t type, const unsigned char *body, size_t size, int64_t deadline) {
    unsigned char frame[520];
    if (size > sizeof(frame) - 6) { errno = EMSGSIZE; return false; }
    uint32_t length = htonl((uint32_t)size);
    uint16_t kind = htons(type);
    memcpy(frame, &length, 4);
    memcpy(frame + 4, &kind, 2);
    memcpy(frame + 6, body, size);
    return transfer(fd, frame, size + 6, true, deadline);
}

// Each request must receive a matching ECU response. Gateway ACKs do not complete a request.
static int diagnostic(int fd, const unsigned char *request, size_t size,
                      unsigned char *response, size_t capacity) {
    int64_t deadline = millis() + 10000;
    unsigned char body[514] = {0xf4, 0x63};
    if (!size || size > sizeof(body) - 2) return -1;
    memcpy(body + 2, request, size);
    if (!send_frame(fd, 1, body, size + 2, deadline)) goto io_error;
    while (millis() < deadline) {
        unsigned char header[6], incoming[65536];
        if (!transfer(fd, header, sizeof(header), false, deadline)) goto io_error;
        uint32_t length;
        memcpy(&length, header, 4);
        length = ntohl(length);
        unsigned kind = ((unsigned)header[4] << 8) | header[5];
        if (length > sizeof(incoming)) {
            fputs("Недопустимый размер ответа HSFZ.\n", stderr); return -1;
        }
        if (!transfer(fd, incoming, length, false, deadline)) goto io_error;
        if (kind == 0x12) {
            const unsigned char alive[] = {0, 0xf4};
            if (!send_frame(fd, 0x13, alive, sizeof(alive), deadline)) goto io_error;
            continue;
        }
        if (kind == 2) continue;
        if (kind >= 0x40) {
            fprintf(stderr, "Шлюз отклонил HSFZ-запрос, код 0x%04X.\n", kind); return -1;
        }
        if (kind != 1 || length < 3 || incoming[0] != 0x63 || incoming[1] != 0xf4) continue;
        unsigned char *uds = incoming + 2;
        size_t uds_size = length - 2;
        if (uds[0] == 0x7f) {
            if (uds_size < 3 || uds[1] != request[0]) continue;
            if (uds[2] == 0x78) continue;
            fprintf(stderr, "NBT отклонил запрос 0x%02X, NRC 0x%02X.\n", request[0], uds[2]);
            return -1;
        }
        if (uds[0] != (unsigned char)(request[0] + 0x40)) continue;
        size_t echoed = request[0] == 0x31 ? 3 : request[0] == 0x22 ? 2 : 1;
        if (uds_size < echoed + 1 || memcmp(uds + 1, request + 1, echoed) != 0) continue;
        if (uds_size > capacity) {
            fputs("Ответ NBT превышает размер буфера.\n", stderr); return -1;
        }
        memcpy(response, uds, uds_size);
        return (int)uds_size;
    }
    errno = ETIMEDOUT;
io_error:
    fprintf(stderr, "Обмен ENET прерван: %s\n", strerror(errno));
    return -1;
}

static bool record_type(unsigned char type) {
    return type == 1 || type == 5 || type == 6 || type == 8 || type == 13;
}

static int identify(int fd) {
    const unsigned char request[] = {0x22, 0xf1, 0x01};
    unsigned char response[65536];
    int n = diagnostic(fd, request, sizeof(request), response, sizeof(response));
    if (n < 0) return -1;
    int start = -1;
    for (int i = 3; i + 16 <= n; i++) {
        if (record_type(response[i]) && response[i + 1] == 0 && response[i + 2] == 0 &&
            record_type(response[i + 8]) && response[i + 9] == 0 && response[i + 10] == 0) {
            start = i;
            break;
        }
    }
    int kind = -1;
    if (start >= 0) {
        for (int i = start; i + 8 <= n; i += 8) {
            if (response[i] != 6) continue;
            uint32_t btld;
            memcpy(&btld, response + i + 1, 4);
            btld = ntohl(btld);
            if (btld == 0x1ffd) return 1;
            if (btld == 0x1275) kind = 0;
        }
    }
    if (kind < 0) fputs("Поддерживаемый BTLD NBT/NBT EVO не найден.\n", stderr);
    return kind;
}

static bool read_head_ip(int fd, struct in_addr *ip) {
    const unsigned char request[] = {0x22, 0x17, 0x2a};
    unsigned char response[512];
    int size = diagnostic(fd, request, sizeof(request), response, sizeof(response));
    if (size < 8 || response[3] != 0) {
        fputs("Головной блок не сообщил IPv4.\n", stderr); return false;
    }
    memcpy(&ip->s_addr, response + 4, 4);
    char host[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, ip, host, sizeof(host));
    if (!single_ipv4(host, ip)) {
        fputs("Головной блок сообщил некорректный IPv4.\n", stderr); return false;
    }
    return true;
}

static const char *security_exponents[] = {
    "998856008382ba602b6ca489a9d0778763472ed4924588b9cf551e80642c318e25833855b6f428d52056176617cbcfd522767d8acdf3e25c0e1ec51eabcffb31029dfae39af27f6f0dc26ada6cc870aa553c08c09d4e5cfc8d41cab301cca28ab1a31264e25160071bf038a921ee53599a5bf763dcad2f779809e8db6d2ed8eb",
    "8a11c1d8697b005b42b0a456584dd0e424435a8ca85d65c88f51c7e23d4f8077602ca500696656c1e183b7ac58725b23d0d0b44d8a3e12d3c711493e010e0acf360753a96163be0557cba0e40ddffb1d7142bfd6ca01fdd25b49b8b0a0259db8c3e18327f5122d75bdd2e0d2fa0386cbfa016af68a166a962abed18683724b0c1e0bed700450644cf151170444f9f991a10e0e6264cd368f0647793e52ebe4d8870bd2729d87a3e420f65eab35761b44b304dac51c8f545ae9d7dfc602b4adbc08433673773be694bdf6a55dd711e5117ae01b84fa9c0c1db89f451e7cb7efdd5abd4d4a2987548a2fc4fc5d08fbe6d6cfa1a5a845170151d2614626f344f42b"
};
static const char *security_moduli[] = {
    "e64c8100c54417904122f6ce7eb8b34b14eac63edb684d16b6ffadc096424a553844d480926e3d3fb081231923b1b7bfb3b1bc5034edd38a152e27ae01b7f8cb698f4b1452c247f6722ebcfa2a893294ae4ff2beb2258e9f97ba70b23f472447fec8233c76494f75dff577a3112f02d5a64bf7a08e9d1e1e4087f880cd835173",
    "cf1aa2c49e388088e408f6818474b956366507d2fc8c18acd6faabd35bf740b31042f7809e198222d245938284ab88b5b9390e744f5d1c3daa99eddd01951036d10afd7e12159d0803b1715614cff8ac29e41fc22f02fcbb88ee9508f0386c9525d244bbef9b44309cbc513c77054a31f7022071cf219fe1401e3a49c52b7093f996187eb85008595850aec5b4e4af13aeb37003198e446fa33d6a4725fa590d1abcd28b7b87d309d316ac7c59c7d38f526f7db32c8a05642fc2bfd1177364252917133fa40ee0a1ceaf4b5f4c65f1daca49e8fe5b608de769ec09242a85eb1eaa4230d4a566173d8c1ab97993bbdaf4e9d2dd83cdf7c80d35a0fbd0cd1e1411"
};

static int security_response(int kind, const unsigned char seed[8], unsigned char output[264]) {
    unsigned char input[16] = {0xff, 0xff, 0xff, 0xff, 0, 0, 0x12, 0x75};
    if (kind) { input[6] = 0x1f; input[7] = 0xfd; }
    memcpy(input + 8, seed, 8);
    unsigned char digest[EVP_MAX_MD_SIZE], reversed[16], result[256];
    unsigned length = 0;
    if (!EVP_Digest(input, sizeof(input), digest, &length, EVP_md5(), NULL) || length != 16) return -1;
    for (size_t i = 0; i < 16; i++) reversed[i] = digest[15 - i];
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *base = BN_bin2bn(reversed, 16, NULL), *exponent = NULL, *modulus = NULL, *value = BN_new();
    int width = kind ? 256 : 128;
    int size = -1;
    if (ctx && base && value && BN_hex2bn(&exponent, security_exponents[kind]) &&
        BN_hex2bn(&modulus, security_moduli[kind]) &&
        BN_mod_exp(value, base, exponent, modulus, ctx) &&
        BN_bn2binpad(value, result, width) == width) {
        const unsigned char prefix[] = {0x31, 0x01, 0xfd, 0x2f, 0, 0, 0, 0};
        memcpy(output, prefix, sizeof(prefix));
        output[7] = kind ? 64 : 32;
        for (int i = 0; i < width; i += 4) memcpy(output + 8 + i, result + width - 4 - i, 4);
        size = width + 8;
    }
    BN_free(base); BN_free(exponent); BN_free(modulus); BN_free(value); BN_CTX_free(ctx);
    return size;
}

static bool activate_ssh(int fd, int kind) {
    const unsigned char session[] = {0x10, 0x03};
    const unsigned char challenge[] = {0x31, 0x01, 0xfd, 0x2e, 0xff, 0xff, 0xff, 0xff};
    const unsigned char enable[] = {0x31, 0x01, 0xfd, 0xac};
    unsigned char response[65536], security[264];
    // The EXE re-identifies before its two additional identification passes.
    for (int i = 0; i < 3; i++) {
        if (identify(fd) != kind) {
            fputs("Повторная идентификация головного блока не совпала.\n", stderr); return false;
        }
    }
    puts("Открываю диагностическую сессию…");
    if (diagnostic(fd, session, sizeof(session), response, sizeof(response)) < 0) return false;
    puts("Выполняю обмен доступа NBT…");
    int n = diagnostic(fd, challenge, sizeof(challenge), response, sizeof(response));
    if (n < 12) {
        fputs("Ответ блока не содержит восьмибайтовый challenge.\n", stderr); return false;
    }
    int size = security_response(kind, response + n - 8, security);
    if (size < 0) { fputs("Ошибка расчёта ответа доступа.\n", stderr); return false; }
    if (diagnostic(fd, security, (size_t)size, response, sizeof(response)) < 0) return false;
    puts("Отправляю Open SSH…");
    return diagnostic(fd, enable, sizeof(enable), response, sizeof(response)) >= 0;
}

static int verify_automatic_ssh(const char *host, unsigned ifindex) {
    char executable[PATH_MAX], resolved[PATH_MAX], iface[IF_NAMESIZE];
    uint32_t length = sizeof(executable);
    if (_NSGetExecutablePath(executable, &length) != 0 || !realpath(executable, resolved)) {
        fputs("Не удалось определить путь утилиты для проверки SSH.\n", stderr); return 2;
    }
    char *args[64] = {"/usr/bin/ssh", "-F", "/dev/null", "-T", "-n",
        "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
        "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=6",
        "-o", "ServerAliveInterval=6", "-o", "ServerAliveCountMax=1",
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
        "-o", "Ciphers=+aes128-cbc,aes256-cbc", NULL};
    size_t i = 23;
    if (ifindex) {
        if (!if_indextoname(ifindex, iface)) { perror("if_indextoname"); return 2; }
        args[i++] = "-B"; args[i++] = iface;
    }
    args[i++] = "-l"; args[i++] = "root"; args[i++] = "--"; args[i++] = (char *)host;
    args[i++] = "exit 0"; args[i] = NULL;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 2; }
    if (pid == 0) {
        if (setenv("NBT_SSH_ASKPASS", "1", 1) || setenv("SSH_ASKPASS", resolved, 1) ||
            setenv("SSH_ASKPASS_REQUIRE", "force", 1)) _exit(126);
        execv(args[0], args);
        _exit(127);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("waitpid"); return 2;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int open_ssh(const struct gateway *gateway) {
    fflush(stdout);
    int fd = tcp_connect(gateway->ip, 6801, gateway->ifindex, 5000);
    if (fd < 0) { perror("Подключение к ENET"); return 1; }
    int kind = identify(fd);
    if (kind < 0) { close(fd); return 1; }
    printf("Найден %s, BTLD %s\n", kind ? "NBT EVO" : "NBT", kind ? "00001FFD" : "00001275");
    struct in_addr head;
    if (!read_head_ip(fd, &head)) { close(fd); return 1; }
    char host[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &head, host, sizeof(host));
    printf("IP головного блока  %s\n", host);
    bool activated = activate_ssh(fd, kind);
    close(fd);
    if (!activated) return 1;
    puts("Команда Open SSH принята. Ожидаю SSH и проверяю вход…");
    fflush(stdout);
    int64_t deadline = millis() + 15000;
    int probe = -1;
    do {
        probe = tcp_connect(head, 22, gateway->ifindex, 1000);
        if (probe >= 0) break;
        usleep(300000);
    } while (millis() < deadline);
    if (probe < 0) {
        fputs("NBT принял Open SSH, но порт SSH пока недоступен. Проверьте маршрут к IP головного блока.\n", stderr);
        return 1;
    }
    close(probe);
    int result = verify_automatic_ssh(host, gateway->ifindex);
    if (result) {
        fputs("NBT принял Open SSH, но вход не подтверждён. Ошибка OpenSSH приведена выше.\n", stderr);
        return result;
    }
    printf("\nДоступ открыт. Вход по SSH подтверждён.\nIP       %s\nЛогин    root\nПароль   ts&SK412\n", host);
    printf("Подключение\nssh -o HostKeyAlgorithms=+ssh-rsa "
           "-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1 "
           "-o Ciphers=+aes128-cbc,aes256-cbc root@%s\n", host);
    return 0;
}

int main(int argc, char **argv) {
    if (getenv("NBT_SSH_ASKPASS") && argc == 2) {
        if (!strstr(argv[1], "password")) return 1;
        puts("ts&SK412");
        return 0;
    }
    const char *target = NULL, *ifname = NULL;
    bool scan_only = false;
    if (argc == 1) {
        puts("Ищу машину по ENET…");
        fflush(stdout);
    } else if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
        usage(); return 0;
    } else if (argc == 3 && !strcmp(argv[1], "--interface")) {
        ifname = argv[2];
        scan_only = true;
    } else if (argc == 3 && !strcmp(argv[1], "--open")) {
        target = argv[2];
    } else if (argc == 3 && !strcmp(argv[1], "--check-ssh")) {
        return check_ssh(argv[2]);
    } else if (argc == 2 && !strcmp(argv[1], "--scan")) {
        scan_only = true;
    } else if (argc == 2 && argv[1][0] != '-') {
        target = argv[1];
    } else {
        usage(); return 2;
    }
    if (target) {
        struct in_addr ip = {0};
        if (!single_ipv4(target, &ip)) {
            fputs("Введите IPv4 одного шлюза.\n", stderr); return 2;
        }
        struct endpoint endpoint = {.target = address(ip, ident_port)};
        strlcpy(endpoint.name, target, sizeof(endpoint.name));
        struct gateway gateway = {.ip = ip};
        // A manual gateway can accept diagnostics even when UDP identification is unavailable.
        int status = discover(&endpoint, 1, &gateway, false);
        if (status == 2) return status;
        return open_ssh(&gateway);
    }
    struct endpoint *items = NULL;
    int count = find_endpoints(ifname, &items);
    if (count < 0) return 2;
    if (!count) {
        fputs("Нет активного Ethernet-интерфейса с IPv4 для поиска. Подключите ENET-адаптер или укажите IP шлюза.\n", stderr);
        free(items); return 1;
    }
    struct gateway gateway = {0};
    int result = discover(items, (size_t)count, scan_only ? NULL : &gateway, !scan_only);
    free(items);
    return result || scan_only ? result : open_ssh(&gateway);
}
