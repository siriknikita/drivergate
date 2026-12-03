/* dg_hello.c - benign user-mode console program (not a driver). Used to check
 * that DriverGate classifies non-driver PE files as such. Never executed. */
#include <stdio.h>

int main(void)
{
    puts("DriverGate benign user-mode fixture");
    return 0;
}
