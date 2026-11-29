run setup.sh as root

compile using `gcc -ljson-c -lseccomp -O2 analyzer.c main.c -o depsb`

run depsb as root
