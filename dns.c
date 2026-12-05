#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <stdarg.h>

#define PORT 53
#define BUF_SIZE 65536 
#define EXTERNAL_DNS "8.8.8.8" 
#define LOG_FILE "dns_server.log"
#define CONFIG_FILE "dnsconfig.txt"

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

void write_log(const char *format, ...) {
    va_list args;
    
    time_t now = time(NULL);
    char time_str[20];
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", localtime(&now));

    printf("[%s] ", time_str);
    
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
    
    FILE *f = fopen(LOG_FILE, "a");
    if (f != NULL) {
        fprintf(f, "[%s] ", time_str);
        va_start(args, format);
        vfprintf(f, format, args);
        va_end(args);
        fclose(f);
    }
}

// cautam domeniul in fisierul local
int get_ip_from_file(const char *domain, char *ip_buffer) {
    FILE *fp = fopen(CONFIG_FILE, "r");
    if (!fp) return 0;

    char line[512];
    time_t now = time(NULL);

    while (fgets(line, sizeof(line), fp) != NULL) {
        char file_domain[256], file_ip[256];
        long long expires_at = 0;
        int fields = sscanf(line, "%255s %255s %lld", file_domain, file_ip, &expires_at);

        if (fields >= 2 && strcmp(domain, file_domain) == 0) {
            // Dacă are timestamp de expirare (fields == 3) și a expirat, îl ignorăm
            if (fields == 3 && expires_at > 0 && now > (time_t)expires_at) {
                continue;
            }
            strcpy(ip_buffer, file_ip);
            fclose(fp);
            return 1;
        }
    }

    fclose(fp);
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
// construim pachetul DNS de raspuns cu IP local
int build_local_response(unsigned char *buffer, int query_len, const char *ip_str) {
    int q_end = get_question_end_offset(buffer, query_len);
    if (q_end < 0) return -1;    
    struct DNS_HEADER *dns = (struct DNS_HEADER *)buffer;
    dns->flags = htons(0x8580);      // response + AA + RD + RA + NOERROR
    dns->ans_count = htons(1);
    dns->auth_count = htons(0);
    dns->add_count = htons(0);

    unsigned char *ans = buffer + q_end;
    // pointer catre nume (compresie DNS 0xC00C)
    *ans++ = 0xC0; *ans++ = 0x0C;
    // type A (1)
    *ans++ = 0x00; *ans++ = 0x01;
    // class IN (1)
    *ans++ = 0x00; *ans++ = 0x01;
    // TTL 300
    *ans++ = 0x00; *ans++ = 0x00; *ans++ = 0x01; *ans++ = 0x2C;
    // data length (4 bytes pt IPv4)
    *ans++ = 0x00; *ans++ = 0x04;

    struct in_addr ip_addr;
    inet_pton(AF_INET, ip_str, &ip_addr);
    memcpy(ans, &ip_addr.s_addr, 4);
    ans += 4;

    return (ans - buffer);
}
//verific daca intrarea este valida sau o actualizez in tabel
static void upsert_cache_entry(const char *domain, const char *ip_str, long long expires_at) {
    FILE *fp = fopen(CONFIG_FILE, "r");
    char tmp_path[256];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", CONFIG_FILE);

    FILE *tmp = fopen(tmp_path, "w");
    if (!tmp) {
        if (fp) fclose(fp);
        return;
    }

    int updated = 0;
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            char d[256], ip[256];
            long long exp = 0;
            int fields = sscanf(line, "%255s %255s %lld", d, ip, &exp);

            if (fields >= 2 && strcmp(d, domain) == 0) {
                if (!updated) {
                    fprintf(tmp, "%s %s %lld\n", domain, ip_str, expires_at);
                    updated = 1;
                }
                // sărim peste eventualele duplicate vechi ale aceluiași domeniu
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
    rename(tmp_path, CONFIG_FILE);
}
//extrag si salvez in fisier local IP-ul de la DNS-ul extern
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
            write_log("Actualizat cache: %s -> %s (expira la %lld)\n", domain, ip_str, expires_at);
            break;
        }

        reader += data_len;
    }
}

int main() {
    int sockfd;
    struct sockaddr_in server_addr, client_addr, forward_addr;
    unsigned char buffer[BUF_SIZE];
    
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
        perror("Eroare la crearea socket-ului");
        exit(EXIT_FAILURE);
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY; 
    server_addr.sin_port = htons(PORT);       

    if (bind(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("Eroare la bind. Ai rulat cu sudo?");
        exit(EXIT_FAILURE);
    }

    memset(&forward_addr, 0, sizeof(forward_addr));
    forward_addr.sin_family = AF_INET;
    forward_addr.sin_port = htons(PORT); 
    inet_pton(AF_INET, EXTERNAL_DNS, &forward_addr.sin_addr);

    write_log("Server DNS pornit si asculta pe portul %d...\n", PORT);

    while (1) {
        socklen_t client_len = sizeof(client_addr);
        int client_bytes = recvfrom(sockfd, buffer, BUF_SIZE, 0, 
                                     (struct sockaddr*)&client_addr, &client_len);
        
        if (client_bytes < 0) continue;

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(client_addr.sin_addr), client_ip, INET_ADDRSTRLEN);
        
        struct DNS_HEADER *dns = (struct DNS_HEADER*)buffer;
        unsigned short req_id = ntohs(dns->id);

        unsigned char *qname = buffer + sizeof(struct DNS_HEADER);
        char domain_str[256];
        decode_domain_name(qname, domain_str);

        if (strstr(domain_str, "arpa") != NULL) continue;
        // obtinem tipul intrebarii (QTYPE)
        unsigned char *qtype_ptr = qname;
        while (*qtype_ptr != 0) qtype_ptr += 1 + (*qtype_ptr);
        qtype_ptr += 1; // trece peste 0x00
        unsigned short qtype = ntohs(*(unsigned short*)qtype_ptr);
        write_log("Cerere #%u de la %s -> %s (tip %u)\n", req_id, client_ip, domain_str, qtype);
        char found_ip[INET_ADDRSTRLEN];
        
        if (qtype == 1 && get_ip_from_file(domain_str, found_ip)) {
            write_log("Interceptat [ID: %d]! Rezolvam LOCAL in IP: %s\n", req_id, found_ip);
            
            int response_len = build_local_response(buffer, client_bytes, found_ip);
            
            sendto(sockfd, buffer, response_len, 0, (struct sockaddr*)&client_addr, client_len);
            write_log("Raspuns LOCAL expediat catre client pentru [ID: %d]\n", req_id);
            
        } else {
            write_log("Nu este in fisier. Forward catre %s pentru [ID: %d]\n", EXTERNAL_DNS, req_id);
            
            int ext_sock;
            if ((ext_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
                write_log("Eroare creare socket extern pentru [ID: %d]\n", req_id);
                continue;
            }

            struct timeval tv;
            tv.tv_sec = 3; tv.tv_usec = 0;
            setsockopt(ext_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            sendto(ext_sock, buffer, client_bytes, 0, 
                  (struct sockaddr*)&forward_addr, sizeof(forward_addr));

            struct sockaddr_in reply_addr;
            socklen_t reply_len = sizeof(reply_addr);
            int forward_bytes = recvfrom(ext_sock, buffer, BUF_SIZE, 0, 
                                        (struct sockaddr*)&reply_addr, &reply_len);

            if (forward_bytes > 0) {
                write_log("Primit raspuns extern pentru [ID: %d] (%d bytes). Trimis inapoi la client.\n", req_id, forward_bytes);

                sendto(sockfd, buffer, forward_bytes, 0, 
                      (struct sockaddr*)&client_addr, client_len);

                if (qtype == 1) 
                {
                    extract_and_cache_ip(buffer, forward_bytes, domain_str);
                }
            }  else {
                    write_log("Timeout (3s) la %s pentru %s -> trimit SERVFAIL\n", EXTERNAL_DNS, domain_str);
                    int q_end = get_question_end_offset(buffer, client_bytes);
                    if (q_end > 0) {
                    struct DNS_HEADER *resp_dns = (struct DNS_HEADER *)buffer;
                    resp_dns->flags = htons(0x8182);
                    resp_dns->ans_count = htons(0);
                    resp_dns->auth_count = htons(0);
                    resp_dns->add_count = htons(0);
                    sendto(sockfd, buffer, q_end, 0, (struct sockaddr*)&client_addr, client_len);
                    }
            }
            close(ext_sock);
        }
    }

    close(sockfd);
    return 0;
}