#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <stdarg.h>
#include <pthread.h>

#define PORT 53
#define BUF_SIZE 65536
#define EXTERNAL_DNS "8.8.8.8"
#define LOG_FILE "dns_server.log"
#define CONFIG_FILE "dnsconfig.txt"
#define CACHE_FILE "dnscache.txt"
#define ALIAS_FILE "dnsalias.txt"

// structura header DNS (12 bytes)
#pragma pack(push, 1)
struct DNS_HEADER {
    unsigned short id;         // id cerere (2 bytes)
    unsigned short flags;      // flaguri (2 bytes)
    unsigned short q_count;    // nr intrebari (2 bytes)
    unsigned short ans_count;  // nr raspunsuri (2 bytes)
    unsigned short auth_count; // nr inreg autoritate (2 bytes)
    unsigned short add_count;  // nr inreg aditionale (2 bytes)
};
#pragma pack(pop)

// datele trimise catre fiecare thread
struct client_request {
    unsigned char buffer[BUF_SIZE];
    int len;
    struct sockaddr_in client_addr;
    socklen_t client_len;
};

static int g_sockfd = -1;
static struct sockaddr_in g_forward_addr;

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_zone_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cache_mutex = PTHREAD_MUTEX_INITIALIZER;

// transformam formatul DNS intr-un string normal
void decode_domain_name(unsigned char* reader, char* output) {
    int p = 0;
    while (*reader != 0) {
        int len = *reader;
        reader++;
        for (int i = 0; i < len; i++) {
            output[p++] = *reader++;
        }
        output[p++] = '.';
    }
    if (p > 0) output[p - 1] = '\0';
    else output[0] = '\0';
}

// codificam un string domeniu (ex: example.com) in format binar DNS
int encode_domain_name(unsigned char *dst, size_t dst_cap, const char *domain) {
    size_t pos = 0;
    const char *start = domain;
    const char *dot;

    while ((dot = strchr(start, '.')) != NULL) {
        size_t len = (size_t)(dot - start);
        if (len == 0 || len > 63 || pos + 1 + len >= dst_cap) return -1;
        dst[pos++] = (unsigned char)len;
        memcpy(dst + pos, start, len);
        pos += len;
        start = dot + 1;
    }

    size_t len = strlen(start);
    if (len == 0 || len > 63 || pos + 1 + len + 1 > dst_cap) return -1;
    dst[pos++] = (unsigned char)len;
    memcpy(dst + pos, start, len);
    pos += len;
    dst[pos++] = 0x00;

    return (int)pos;
}

void write_log(const char *format, ...) {
    pthread_mutex_lock(&g_log_mutex);

    va_list args;
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);

    char time_str[20];
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", &tm_now);

    printf("[%s] ", time_str);
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
    fflush(stdout);

    FILE *f = fopen(LOG_FILE, "a");
    if (f != NULL) {
        fprintf(f, "[%s] ", time_str);
        va_start(args, format);
        vfprintf(f, format, args);
        va_end(args);
        fclose(f);
    }

    pthread_mutex_unlock(&g_log_mutex);
}

static int is_comment_or_empty(const char *line) {
    for (size_t i = 0; line[i] != '\0'; i++) {
        if (line[i] == '#') return 1;
        if (line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && line[i] != '\n') return 0;
    }
    return 1;
}

// cautam domeniul in fisierul local static (inregistrari A)
int get_ip_from_file(const char *domain, char *ip_buffer, unsigned int *ttl_out) {
    pthread_mutex_lock(&g_zone_mutex);

    FILE *fp = fopen(CONFIG_FILE, "r");
    if (!fp) {
        pthread_mutex_unlock(&g_zone_mutex);
        return 0;
    }

    char line[512];
    char wildcard_ip[INET_ADDRSTRLEN] = {0};
    unsigned int wildcard_ttl = 300;
    int has_wildcard = 0;

    const char *first_dot = strchr(domain, '.');

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (is_comment_or_empty(line)) continue;

        char file_domain[256], file_ip[256];
        unsigned int ttl = 300;
        int fields = sscanf(line, "%255s %255s %u", file_domain, file_ip, &ttl);

        if (fields >= 2 && strcasecmp(domain, file_domain) == 0) {
            strcpy(ip_buffer, file_ip);
            if (ttl_out) *ttl_out = ttl;
            fclose(fp);
            pthread_mutex_unlock(&g_zone_mutex);
            return 1;
        }

        if (fields >= 2 && first_dot && strncmp(file_domain, "*.", 2) == 0 &&
            strcasecmp(first_dot + 1, file_domain + 2) == 0) {
            strcpy(wildcard_ip, file_ip);
            wildcard_ttl = ttl;
            has_wildcard = 1;
        }
    }

    fclose(fp);
    pthread_mutex_unlock(&g_zone_mutex);

    if (has_wildcard) {
        strcpy(ip_buffer, wildcard_ip);
        if (ttl_out) *ttl_out = wildcard_ttl;
        return 1;
    }
    return 0;
}

// cautam domeniul in cache-ul local (respectand TTL-ul)
int get_ip_from_cache(const char *domain, char *ip_buffer, unsigned int *ttl_remaining, int *expired_out) {
    pthread_mutex_lock(&g_cache_mutex);

    FILE *fp = fopen(CACHE_FILE, "r");
    if (!fp) {
        pthread_mutex_unlock(&g_cache_mutex);
        return 0;
    }

    char line[512];
    time_t now = time(NULL);
    if (expired_out) *expired_out = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (is_comment_or_empty(line)) continue;

        char file_domain[256], file_ip[256];
        long long expires_at = 0;
        int fields = sscanf(line, "%255s %255s %lld", file_domain, file_ip, &expires_at);

        if (fields >= 3 && strcasecmp(domain, file_domain) == 0) {
            if (now <= (time_t)expires_at) {
                strcpy(ip_buffer, file_ip);
                if (ttl_remaining) *ttl_remaining = (unsigned int)(expires_at - now);
                fclose(fp);
                pthread_mutex_unlock(&g_cache_mutex);
                return 1;
            }
            if (expired_out) *expired_out = 1;
        }
    }

    fclose(fp);
    pthread_mutex_unlock(&g_cache_mutex);
    return 0;
}

// cautam aliasul CNAME in fisierul dedicat
int get_cname_from_file(const char *domain, char *target_buffer) {
    pthread_mutex_lock(&g_zone_mutex);

    FILE *fp = fopen(ALIAS_FILE, "r");
    if (!fp) {
        pthread_mutex_unlock(&g_zone_mutex);
        return 0;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (is_comment_or_empty(line)) continue;

        char alias_domain[256], target_domain[256];
        int fields = sscanf(line, "%255s %255s", alias_domain, target_domain);

        if (fields == 2 && strcasecmp(domain, alias_domain) == 0) {
            strcpy(target_buffer, target_domain);
            fclose(fp);
            pthread_mutex_unlock(&g_zone_mutex);
            return 1;
        }
    }

    fclose(fp);
    pthread_mutex_unlock(&g_zone_mutex);
    return 0;
}

// obtinem offset-ul de sfarsit al sectiunii question
int get_question_end_offset(unsigned char *buffer, int buf_len) {
    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    int q_count = ntohs(dns->q_count);
    unsigned char *ptr = buffer + sizeof(struct DNS_HEADER);
    unsigned char *end = buffer + buf_len;

    for (int i = 0; i < q_count; i++) {
        while (ptr < end && *ptr != 0) {
            if ((*ptr & 0xC0) == 0xC0) {
                ptr += 2;
                break;
            }
            ptr += 1 + (*ptr);
        }
        if (ptr < end && *ptr == 0) ptr += 1;
        ptr += 4; // QTYPE (2) + QCLASS (2)
        if (ptr > end) return -1;
    }
    return (int)(ptr - buffer);
}

// construim pachetul DNS de raspuns cu IP local / cache (TYPE A = 1)
int build_local_response(unsigned char *buffer, int query_len, const char *ip_str, unsigned int ttl) {
    int q_end = get_question_end_offset(buffer, query_len);
    if (q_end < 0 || q_end + 16 > BUF_SIZE) return -1;

    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    dns->flags = htons(0x8580);      // response + AA + RD + RA + NOERROR
    dns->ans_count = htons(1);
    dns->auth_count = htons(0);
    dns->add_count = htons(0);

    unsigned char *ans = buffer + q_end;
    *ans++ = 0xC0; *ans++ = 0x0C; // pointer catre nume
    *ans++ = 0x00; *ans++ = 0x01; // type A (1)
    *ans++ = 0x00; *ans++ = 0x01; // class IN (1)

    unsigned int net_ttl = htonl(ttl);
    memcpy(ans, &net_ttl, 4);
    ans += 4;

    *ans++ = 0x00; *ans++ = 0x04; // data length (4 bytes pt IPv4)

    struct in_addr ip_addr;
    if (inet_pton(AF_INET, ip_str, &ip_addr) != 1) return -1;
    memcpy(ans, &ip_addr.s_addr, 4);
    ans += 4;

    return (int)(ans - buffer);
}

// construim pachetul DNS de raspuns cu alias CNAME (TYPE CNAME = 5)
int build_cname_response(unsigned char *buffer, int query_len, const char *target_domain) {
    int q_end = get_question_end_offset(buffer, query_len);
    if (q_end < 0) return -1;

    unsigned char encoded_target[256];
    int target_len = encode_domain_name(encoded_target, sizeof(encoded_target), target_domain);
    if (target_len <= 0 || q_end + 12 + target_len > BUF_SIZE) return -1;

    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    dns->flags = htons(0x8580);      // response + AA + RD + RA + NOERROR
    dns->ans_count = htons(1);
    dns->auth_count = htons(0);
    dns->add_count = htons(0);

    unsigned char *ans = buffer + q_end;
    *ans++ = 0xC0; *ans++ = 0x0C; // pointer catre nume
    *ans++ = 0x00; *ans++ = 0x05; // type CNAME (5)
    *ans++ = 0x00; *ans++ = 0x01; // class IN (1)
    *ans++ = 0x00; *ans++ = 0x00; *ans++ = 0x01; *ans++ = 0x2C; // TTL 300

    *ans++ = (unsigned char)((target_len >> 8) & 0xFF);
    *ans++ = (unsigned char)(target_len & 0xFF);

    memcpy(ans, encoded_target, (size_t)target_len);
    ans += target_len;

    return (int)(ans - buffer);
}

// verific daca intrarea este valida sau o actualizez in cache
static void upsert_cache_entry(const char *domain, const char *ip_str, long long expires_at) {
    pthread_mutex_lock(&g_cache_mutex);

    FILE *fp = fopen(CACHE_FILE, "r");
    char tmp_path[256];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", CACHE_FILE);

    FILE *tmp = fopen(tmp_path, "w");
    if (!tmp) {
        if (fp) fclose(fp);
        pthread_mutex_unlock(&g_cache_mutex);
        return;
    }

    int updated = 0;
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            if (is_comment_or_empty(line)) continue;

            char d[256], ip[256];
            long long exp = 0;
            int fields = sscanf(line, "%255s %255s %lld", d, ip, &exp);

            if (fields >= 2 && strcasecmp(d, domain) == 0) {
                if (!updated) {
                    fprintf(tmp, "%s %s %lld\n", domain, ip_str, expires_at);
                    updated = 1;
                }
                continue;
            }
            fputs(line, tmp);
        }
        fclose(fp);
    }

    if (!updated) {
        fprintf(tmp, "%s %s %lld\n", domain, ip_str, expires_at);
    }

    fclose(tmp);
    rename(tmp_path, CACHE_FILE);

    pthread_mutex_unlock(&g_cache_mutex);
}

// extrag si salvez in cache IP-ul de la DNS-ul extern
void extract_and_cache_ip(unsigned char *buffer, int buf_len, const char *domain) {
    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    int ans_count = ntohs(dns->ans_count);
    if (ans_count == 0) return;

    int q_end = get_question_end_offset(buffer, buf_len);
    if (q_end < 0) return;

    unsigned char *reader = buffer + q_end;
    unsigned char *end = buffer + buf_len;

    for (int i = 0; i < ans_count; i++) {
        if (reader >= end) break;

        if ((*reader & 0xC0) == 0xC0) {
            reader += 2;
        } else {
            while (reader < end && *reader != 0) {
                reader += 1 + (*reader);
            }
            if (reader < end) reader += 1;
        }

        if (reader + 10 > end) break;

        unsigned short type = ntohs(*(unsigned short*)reader);
        reader += 2; // TYPE
        reader += 2; // CLASS
        unsigned int ttl = ntohl(*(unsigned int*)reader);
        reader += 4; // TTL (4 bytes)
        unsigned short data_len = ntohs(*(unsigned short*)reader);
        reader += 2; // RDLENGTH

        if (reader + data_len > end) break;

        if (type == 1 && data_len == 4) {
            struct in_addr ip_addr;
            memcpy(&ip_addr.s_addr, reader, 4);

            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ip_addr, ip_str, INET_ADDRSTRLEN);

            long long expires_at = (long long)(time(NULL) + (time_t)ttl);
            upsert_cache_entry(domain, ip_str, expires_at);
            write_log("Actualizat cache: %s -> %s (TTL %u, expira la %lld)\n", domain, ip_str, ttl, expires_at);
            break;
        }

        reader += data_len;
    }
}

static void log_zone_stats(void) {
    int a_count = 0, cname_count = 0;
    char line[512], a[256], b[256];

    pthread_mutex_lock(&g_zone_mutex);

    FILE *fp = fopen(CONFIG_FILE, "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp) != NULL) {
            if (!is_comment_or_empty(line) && sscanf(line, "%255s %255s", a, b) == 2) a_count++;
        }
        fclose(fp);
    }

    fp = fopen(ALIAS_FILE, "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp) != NULL) {
            if (!is_comment_or_empty(line) && sscanf(line, "%255s %255s", a, b) == 2) cname_count++;
        }
        fclose(fp);
    }

    pthread_mutex_unlock(&g_zone_mutex);

    write_log("Zona incarcata: %d inregistrari A (%s), %d alias-uri CNAME (%s)\n",
              a_count, CONFIG_FILE, cname_count, ALIAS_FILE);
}

// functia executata de fiecare thread pentru o cerere DNS
void *handle_client(void *arg) {
    struct client_request *req = (struct client_request *)arg;
    unsigned char *buffer = req->buffer;
    int client_bytes = req->len;

    char client_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(req->client_addr.sin_addr), client_ip, INET_ADDRSTRLEN);

    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    unsigned short req_id = ntohs(dns->id);

    unsigned char *qname = buffer + sizeof(struct DNS_HEADER);
    char domain_str[256];
    decode_domain_name(qname, domain_str);

    if (strstr(domain_str, ".arpa") != NULL) {
        free(req);
        return NULL;
    }

    unsigned char *qtype_ptr = qname;
    unsigned char *end_ptr = buffer + client_bytes;
    while (qtype_ptr < end_ptr && *qtype_ptr != 0) qtype_ptr += 1 + (*qtype_ptr);
    if (qtype_ptr + 3 > end_ptr) {
        free(req);
        return NULL;
    }
    qtype_ptr += 1;
    unsigned short qtype = ntohs(*(unsigned short*)qtype_ptr);
    write_log("Cerere #%u de la %s -> %s (tip %u)\n", req_id, client_ip, domain_str, qtype);

    char found_ip[INET_ADDRSTRLEN];
    char found_target[256];
    unsigned int ttl_val = 300;
    int cache_expired = 0;

    if (qtype == 1 && get_ip_from_file(domain_str, found_ip, &ttl_val)) {
        write_log("Interceptat [ID: %d]! Rezolvam LOCAL (static) in IP: %s (TTL %u)\n",
                  req_id, found_ip, ttl_val);

        int response_len = build_local_response(buffer, client_bytes, found_ip, ttl_val);
        if (response_len > 0) {
            sendto(g_sockfd, buffer, response_len, 0,
                   (struct sockaddr*)&req->client_addr, req->client_len);
            write_log("Raspuns LOCAL expediat catre client pentru [ID: %d]\n", req_id);
        }
    } else if (qtype == 1 && get_ip_from_cache(domain_str, found_ip, &ttl_val, &cache_expired)) {
        write_log("CACHE HIT [ID: %d]! %s -> %s (TTL ramas %u)\n", req_id, domain_str, found_ip, ttl_val);

        int response_len = build_local_response(buffer, client_bytes, found_ip, ttl_val);
        if (response_len > 0) {
            sendto(g_sockfd, buffer, response_len, 0,
                   (struct sockaddr*)&req->client_addr, req->client_len);
            write_log("Raspuns CACHE expediat catre client pentru [ID: %d]\n", req_id);
        }
    } else if ((qtype == 1 || qtype == 5) && get_cname_from_file(domain_str, found_target)) {
        write_log("Interceptat [ID: %d]! Alias CNAME: %s -> %s\n", req_id, domain_str, found_target);

        int response_len = build_cname_response(buffer, client_bytes, found_target);
        if (response_len > 0) {
            sendto(g_sockfd, buffer, response_len, 0,
                   (struct sockaddr*)&req->client_addr, req->client_len);
            write_log("Raspuns CNAME expediat catre client pentru [ID: %d]\n", req_id);
        }
    } else {
        if (cache_expired) {
            write_log("CACHE EXPIRED pentru %s -> forward catre %s [ID: %d]\n",
                      domain_str, EXTERNAL_DNS, req_id);
        } else {
            write_log("Nu este in zona/cache. Forward catre %s pentru [ID: %d]\n", EXTERNAL_DNS, req_id);
        }

        int ext_sock;
        if ((ext_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
            write_log("Eroare creare socket extern pentru [ID: %d]\n", req_id);
            free(req);
            return NULL;
        }

        struct timeval tv;
        tv.tv_sec = 3; tv.tv_usec = 0;
        setsockopt(ext_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        sendto(ext_sock, buffer, client_bytes, 0,
               (struct sockaddr*)&g_forward_addr, sizeof(g_forward_addr));

        struct sockaddr_in reply_addr;
        socklen_t reply_len = sizeof(reply_addr);
        int forward_bytes = recvfrom(ext_sock, buffer, BUF_SIZE, 0,
                                     (struct sockaddr*)&reply_addr, &reply_len);

        if (forward_bytes > 0) {
            write_log("Primit raspuns extern pentru [ID: %d] (%d bytes). Trimis inapoi la client.\n",
                      req_id, forward_bytes);

            sendto(g_sockfd, buffer, forward_bytes, 0,
                   (struct sockaddr*)&req->client_addr, req->client_len);

            if (qtype == 1) {
                extract_and_cache_ip(buffer, forward_bytes, domain_str);
            }
        } else {
            write_log("Timeout (3s) la %s pentru %s -> trimit SERVFAIL\n", EXTERNAL_DNS, domain_str);
            int q_end = get_question_end_offset(buffer, client_bytes);
            if (q_end > 0) {
                struct DNS_HEADER *resp_dns = (struct DNS_HEADER *)buffer;
                resp_dns->flags = htons(0x8182);
                resp_dns->ans_count = htons(0);
                resp_dns->auth_count = htons(0);
                resp_dns->add_count = htons(0);
                sendto(g_sockfd, buffer, q_end, 0,
                       (struct sockaddr*)&req->client_addr, req->client_len);
            }
        }
        close(ext_sock);
    }

    free(req);
    return NULL;
}

int main() {
    struct sockaddr_in server_addr;

    if ((g_sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
        perror("Eroare la crearea socket-ului");
        exit(EXIT_FAILURE);
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(PORT);

    if (bind(g_sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("Eroare la bind. Ai rulat cu sudo?");
        exit(EXIT_FAILURE);
    }

    memset(&g_forward_addr, 0, sizeof(g_forward_addr));
    g_forward_addr.sin_family = AF_INET;
    g_forward_addr.sin_port = htons(PORT);
    inet_pton(AF_INET, EXTERNAL_DNS, &g_forward_addr.sin_addr);

    log_zone_stats();
    write_log("Server DNS pornit si asculta pe portul %d...\n", PORT);

    while (1) {
        struct client_request *req = malloc(sizeof(struct client_request));
        if (!req) continue;

        req->client_len = sizeof(req->client_addr);
        req->len = recvfrom(g_sockfd, req->buffer, BUF_SIZE, 0,
                            (struct sockaddr*)&req->client_addr, &req->client_len);

        if (req->len < 0) {
            free(req);
            continue;
        }

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_client, req) != 0) {
            write_log("Eroare la crearea thread-ului\n");
            free(req);
            continue;
        }
        pthread_detach(tid);
    }

    close(g_sockfd);
    return 0;
}