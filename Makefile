all: dns

dns: dns.c
	gcc -Wall -Wextra -O2 dns.c -o dns -lpthread