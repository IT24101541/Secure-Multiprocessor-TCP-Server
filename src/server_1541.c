#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/wait.h>
#include <openssl/sha.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/stat.h>

#define PORT 50541
#define SID "1015"
#define BASE_DIR "/srv/ie2102/IT24101541"
#define SESSION_FILE "/srv/ie2102/IT24101541/sessions.txt"
#define LOCKOUT_FILE "/srv/ie2102/IT24101541/lockout.txt"
#define LOG_FILE "server_IT24101541.log"
#define TOKEN_EXPIRY 300
#define MAX_LOGIN_ATTEMPTS 3
#define RATE_LIMIT 10

//Globals
char client_ip[INET_ADDRSTRLEN] = "unknown";
char client_full_addr[64] = "unknown:0";
int request_count = 0;
time_t rate_window_start = 0;

//SIGCHLD Handler
void sigchld_handler(int s) {
    (void)s;
    while(waitpid(-1, NULL, WNOHANG) > 0);
}

//Logging with IP:PORT
void write_log(char *username, char *command, char *result) {
    FILE *f = fopen(LOG_FILE, "a");
    if(f == NULL) return;
    time_t now = time(NULL);
    char *timestamp = ctime(&now);
    timestamp[strlen(timestamp)-1] = '\0';
    fprintf(f, "[%s] IP:%s PID:%d USER:%s CMD:%s RESULT:%s\n",
            timestamp, client_full_addr, getpid(), username, command, result);
    fclose(f);
}

//SESSION MANAGEMENT
void save_session(char *token, char *username) {
    FILE *f = fopen(SESSION_FILE, "a");
    if(f == NULL) return;
    fprintf(f, "%s:%s:%ld\n", token, username, time(NULL));
    fclose(f);
}

int validate_session_file(char *token, char *username_out) {
    FILE *f = fopen(SESSION_FILE, "r");
    if(f == NULL) return 0;
    char line[256];
    while(fgets(line, sizeof(line), f) != NULL) {
        char linecopy[256];
        strcpy(linecopy, line);
        char *t = strtok(linecopy, ":");
        char *u = strtok(NULL, ":");
        char *ts = strtok(NULL, ":\n");
        if(t && u && ts && strcmp(t, token) == 0) {
            if(time(NULL) - atol(ts) < TOKEN_EXPIRY) {
                if(username_out) strcpy(username_out, u);
                fclose(f);
                return 1;
            }
        }
    }
    fclose(f);
    return 0;
}

void delete_session(char *token) {
    FILE *f = fopen(SESSION_FILE, "r");
    char alllines[4096] = "";
    char line[256];
    if(f != NULL) {
        while(fgets(line, sizeof(line), f) != NULL) {
            char linecopy[256];
            strcpy(linecopy, line);
            char *t = strtok(linecopy, ":");
            if(t && strcmp(t, token) != 0)
                strcat(alllines, line);
        }
        fclose(f);
    }
    f = fopen(SESSION_FILE, "w");
    if(f != NULL) {
        fprintf(f, "%s", alllines);
        fclose(f);
    }
}

//ABUSE PROTECTION
int is_locked_out(char *username) {
    FILE *f = fopen(LOCKOUT_FILE, "r");
    if(f == NULL) return 0;
    char line[256];
    while(fgets(line, sizeof(line), f) != NULL) {
        char linecopy[256];
        strcpy(linecopy, line);
        char *u = strtok(linecopy, ":");
        char *attempts = strtok(NULL, ":");
        char *locktime = strtok(NULL, ":\n");
        if(u && strcmp(u, username) == 0) {
            int att = atoi(attempts);
            time_t lt = (time_t)atol(locktime);
            fclose(f);
            if(att >= MAX_LOGIN_ATTEMPTS && time(NULL) - lt < 300)
                return 1;
            return 0;
        }
    }
    fclose(f);
    return 0;
}

void record_failed_login(char *username) {
    int attempts = 0;
    FILE *f = fopen(LOCKOUT_FILE, "r");
    char alllines[4096] = "";
    char line[256];
    int found = 0;
    if(f != NULL) {
        while(fgets(line, sizeof(line), f) != NULL) {
            char linecopy[256];
            strcpy(linecopy, line);
            char *u = strtok(linecopy, ":");
            char *att = strtok(NULL, ":");
            if(u && strcmp(u, username) == 0) {
                attempts = atoi(att) + 1;
                found = 1;
                char newline[256];
                snprintf(newline, sizeof(newline), "%s:%d:%ld\n", username, attempts, time(NULL));
                strcat(alllines, newline);
            } else {
                strcat(alllines, line);
            }
        }
        fclose(f);
    }
    if(!found) {
        attempts = 1;
        char newline[256];
        snprintf(newline, sizeof(newline), "%s:%d:%ld\n", username, attempts, time(NULL));
        strcat(alllines, newline);
    }
    f = fopen(LOCKOUT_FILE, "w");
    if(f != NULL) {
        fprintf(f, "%s", alllines);
        fclose(f);
    }
}

void clear_failed_logins(char *username) {
    FILE *f = fopen(LOCKOUT_FILE, "r");
    char alllines[4096] = "";
    char line[256];
    if(f != NULL) {
        while(fgets(line, sizeof(line), f) != NULL) {
            char linecopy[256];
            strcpy(linecopy, line);
            char *u = strtok(linecopy, ":");
            if(u && strcmp(u, username) != 0)
                strcat(alllines, line);
        }
        fclose(f);
    }
    f = fopen(LOCKOUT_FILE, "w");
    if(f != NULL) {
        fprintf(f, "%s", alllines);
        fclose(f);
    }
}

int check_rate_limit() {
    if(rate_window_start == 0) rate_window_start = time(NULL);
    if(time(NULL) - rate_window_start > 60) {
        request_count = 0;
        rate_window_start = time(NULL);
    }
    request_count++;
    if(request_count > RATE_LIMIT) return 0;
    return 1;
}

int valid_username(char *username) {
    if(!username) return 0;
    if(strlen(username) == 0 || strlen(username) > 32) return 0;
    for(int i = 0; i < (int)strlen(username); i++) {
        char c = username[i];
        if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') || c == '_')) {
            return 0;
        }
    }
    return 1;
}

//HELPERS
void generate_salt(char *salt) {
    char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    srand(time(NULL) ^ getpid());
    for(int i = 0; i < 8; i++)
        salt[i] = charset[rand() % 36];
    salt[8] = '\0';
}

void hash_password(char *password, char *salt, char *output) {
    char combined[256];
    snprintf(combined, sizeof(combined), "%s%s", password, salt);
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char*)combined, strlen(combined), hash);
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        sprintf(output + (i*2), "%02x", hash[i]);
    output[64] = '\0';
}

void generate_token(char *token) {
    char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    srand(time(NULL) ^ getpid());
    for(int i = 0; i < 31; i++)
        token[i] = charset[rand() % 36];
    token[31] = '\0';
}

int read_line(int fd, char *buf, int maxlen) {
    int n = 0;
    char c;
    while(n < maxlen - 1) {
        int r = recv(fd, &c, 1, 0);
        if(r <= 0) return -1;
        if(c == '\n') break;
        if(c != '\r') buf[n++] = c;
    }
    buf[n] = '\0';
    return n;
}

int user_exists(char *username) {
    char userdir[256];
    snprintf(userdir, sizeof(userdir), "%s/%s", BASE_DIR, username);
    struct stat st;
    return (stat(userdir, &st) == 0 && S_ISDIR(st.st_mode));
}

//COMMAND HANDLERS
void handle_register(int connfd, char *username, char *password) {
    if(!valid_username(username)) {
        send(connfd, "ERR 400 SID:1015 invalid username\n", 34, 0);
        write_log("unknown", "REGISTER", "ERR invalid username");
        return;
    }
    if(!password || strlen(password) == 0) {
        send(connfd, "ERR 400 SID:1015 missing password\n", 34, 0);
        write_log("unknown", "REGISTER", "ERR missing password");
        return;
    }
    if(user_exists(username)) {
        send(connfd, "ERR 409 SID:1015 user already exists\n", 37, 0);
        write_log(username, "REGISTER", "ERR user exists");
        return;
    }

    char userdir[256];
    snprintf(userdir, sizeof(userdir), "%s/%s", BASE_DIR, username);
    char mkcmd[512];
    snprintf(mkcmd, sizeof(mkcmd), "mkdir -p %s", userdir);
    system(mkcmd);

    char salt[9];
    generate_salt(salt);
    char hash[65];
    hash_password(password, salt, hash);

    char profilepath[256];
    snprintf(profilepath, sizeof(profilepath), "%s/%s/profile.txt", BASE_DIR, username);
    FILE *f = fopen(profilepath, "w");
    if(f == NULL) {
        send(connfd, "ERR 500 SID:1015 server error\n", 30, 0);
        write_log(username, "REGISTER", "ERR server error");
        return;
    }
    fprintf(f, "%s:%s:%s\n", username, salt, hash);
    fclose(f);

    send(connfd, "OK 200 SID:1015 registered\n", 27, 0);
    write_log(username, "REGISTER", "OK registered");
}

void handle_login(int connfd, char *username, char *password) {
    if(!username || !password) {
        send(connfd, "ERR 400 SID:1015 missing credentials\n", 37, 0);
        write_log("unknown", "LOGIN", "ERR missing credentials");
        return;
    }
    if(is_locked_out(username)) {
        send(connfd, "ERR 429 SID:1015 account locked\n", 32, 0);
        write_log(username, "LOGIN", "ERR account locked");
        return;
    }

    char profilepath[256];
    snprintf(profilepath, sizeof(profilepath), "%s/%s/profile.txt", BASE_DIR, username);
    FILE *f = fopen(profilepath, "r");
    if(f == NULL) {
        record_failed_login(username);
        send(connfd, "ERR 401 SID:1015 invalid credentials\n", 37, 0);
        write_log(username, "LOGIN", "ERR invalid credentials");
        return;
    }

    char line[256], stored_salt[9], stored_hash[65];
    int found = 0;
    if(fgets(line, sizeof(line), f) != NULL) {
        char linecopy[256];
        strcpy(linecopy, line);
        char *u = strtok(linecopy, ":");
        char *s = strtok(NULL, ":");
        char *h = strtok(NULL, ":\n");
        if(u && s && h && strcmp(u, username) == 0) {
            strcpy(stored_salt, s);
            strcpy(stored_hash, h);
            found = 1;
        }
    }
    fclose(f);

    if(!found) {
        record_failed_login(username);
        send(connfd, "ERR 401 SID:1015 invalid credentials\n", 37, 0);
        write_log(username, "LOGIN", "ERR invalid credentials");
        return;
    }

    char hash[65];
    hash_password(password, stored_salt, hash);
    if(strcmp(hash, stored_hash) != 0) {
        record_failed_login(username);
        send(connfd, "ERR 401 SID:1015 invalid credentials\n", 37, 0);
        write_log(username, "LOGIN", "ERR wrong password");
        return;
    }

    clear_failed_logins(username);
    char token[32];
    generate_token(token);
    save_session(token, username);

    char response[128];
    snprintf(response, sizeof(response), "OK 200 SID:1015 token:%s\n", token);
    send(connfd, response, strlen(response), 0);
    write_log(username, "LOGIN", "OK logged in");
}

void handle_logout(int connfd, char *token) {
    if(!token || !validate_session_file(token, NULL)) {
        send(connfd, "ERR 401 SID:1015 not logged in\n", 31, 0);
        write_log("unknown", "LOGOUT", "ERR not logged in");
        return;
    }
    char loguser[32] = "unknown";
    validate_session_file(token, loguser);
    delete_session(token);
    send(connfd, "OK 200 SID:1015 logged out\n", 27, 0);
    write_log(loguser, "LOGOUT", "OK logged out");
}

//CLIENT HANDLER
void handle_client(int connfd) {
    while(1) {
        if(!check_rate_limit()) {
            send(connfd, "ERR 429 SID:1015 rate limit exceeded\n", 37, 0);
            write_log("unknown", "REQUEST", "ERR rate limited");
            break;
        }

        char lenline[64];
        if(read_line(connfd, lenline, sizeof(lenline)) < 0) break;

        if(strncmp(lenline, "LEN:", 4) != 0) {
            send(connfd, "ERR 400 SID:1015 invalid format\n", 32, 0);
            write_log("unknown", "FRAME", "ERR invalid format");
            break;
        }

        int paylen = atoi(lenline + 4);
        if(paylen <= 0 || paylen > 4096) {
            send(connfd, "ERR 413 SID:1015 payload too large\n", 35, 0);
            write_log("unknown", "FRAME", "ERR payload too large");
            break;
        }

        char payload[4097];
        int received = 0;
        while(received < paylen) {
            int r = recv(connfd, payload + received, paylen - received, 0);
            if(r <= 0) break;
            received += r;
        }
        payload[received] = '\0';

        char payloadcopy[4097];
        strcpy(payloadcopy, payload);
        char *cmd = strtok(payloadcopy, " ");
        char *arg1 = strtok(NULL, " ");
        char *arg2 = strtok(NULL, " \n");

        if(!cmd) {
            send(connfd, "ERR 400 SID:1015 empty command\n", 31, 0);
        }
        else if(strcmp(cmd, "REGISTER") == 0) {
            handle_register(connfd, arg1, arg2);
        }
        else if(strcmp(cmd, "LOGIN") == 0) {
            handle_login(connfd, arg1, arg2);
        }
        else if(strcmp(cmd, "LOGOUT") == 0) {
            handle_logout(connfd, arg1);
        }
        else if(strcmp(cmd, "QUIT") == 0) {
            send(connfd, "OK 200 SID:1015 goodbye\n", 24, 0);
            break;
        }
        else {
            send(connfd, "ERR 400 SID:1015 unknown command\n", 33, 0);
            write_log("unknown", cmd, "ERR unknown command");
        }
    }
    close(connfd);
}

//MAIN
int main() {
    int listenfd, connfd;
    struct sockaddr_in addr;

    listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if(listenfd < 0) { perror("socket"); exit(1); }

    int opt = 1;
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if(bind(listenfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); exit(1);
    }

    listen(listenfd, 10);
    printf("Server running on port %d (SID:%s)\n", PORT, SID);

    signal(SIGCHLD, sigchld_handler);

    while(1) {
        socklen_t addrlen = sizeof(addr);
        connfd = accept(listenfd, (struct sockaddr*)&addr, &addrlen);
        if(connfd < 0) continue;

        inet_ntop(AF_INET, &addr.sin_addr, client_ip, INET_ADDRSTRLEN);
        int client_port = ntohs(addr.sin_port);
        snprintf(client_full_addr, sizeof(client_full_addr), "%s:%d", client_ip, client_port);

        if(fork() == 0) {
            close(listenfd);
            handle_client(connfd);
            exit(0);
        } else {
            close(connfd);
        }
    }
    return 0;
}
