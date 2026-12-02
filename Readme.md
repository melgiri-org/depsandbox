### Setup

`chmod +x setup.sh`

`./setup.sh` or `sudo ./setup.sh` if user is not root

### Dependence

* libjson-c-dev
* libseccomp-dev

### Usage

`./depsb <command_to_run>` or `sudo ./depsb <command_to_run>` if user is not root

### Compileing

compile using `gcc -s -ljson-c -lseccomp -O2 analyzer.c main.c -o depsb`
