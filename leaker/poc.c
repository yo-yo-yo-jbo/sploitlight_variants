/****************************************************************************************
*                                                                                       *
*  File:       poc.c                                                                    *
*  Purpose:    Proof-of-concept binary for CPU-based data leakage.                      *
*                                                                                       *
****************************************************************************************/
#include "leaker.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>

/****************************************************************************************
*                                                                                       *
*  Constant :  CHILD_SLEEP_TIME_SECONDS                                                 *
*  Purpose:    The time the child process (leaker) sleeps before leaking.               *
*  Remarks:    - Done to simulate measuring process starting before child process.      *
*                                                                                       *
****************************************************************************************/
#define CHILD_SLEEP_TIME_SECONDS (5)

/****************************************************************************************
*                                                                                       *
*  Function:   child_proc                                                               *
*  Purpose:    Simulates the leaker process as the child process.                       *
*  Parameters: - buffer - The buffer to leak.                                           *
*              - size - The size to leak.                                               *
*                                                                                       *
****************************************************************************************/
static
void
child_proc(
    uint8_t* buffer,
    uint8_t size
)
{
    // Sleep for a while to simulate child leaking after measurement starts
    sleep(CHILD_SLEEP_TIME_SECONDS);

    // Leak the buffer
    leak_bytes(buffer, size, true);
}

/****************************************************************************************
*                                                                                       *
*  Function:   on_leak_sync                                                             *
*  Purpose:    The clock synchronization handler for the the measuring process.         *
*  Returns:    True, always.                                                            *
*                                                                                       *
****************************************************************************************/
static
bool
on_leak_sync(void)
{
    // Simply prints out info 
    printf("Synchronized clocks.\n");

    // Returns true
    return true;
}


/****************************************************************************************
*                                                                                       *
*  Function:   on_leak_buffer                                                           *
*  Purpose:    The leak handler for the parent process (the measuring process).         *
*  Parameters: - buffer - The leaked buffer.                                            *
*              - size - The buffer's size.                                              *
*  Returns:    True, always.                                                            *
*  Remarks:    - Just prints out the leaked data.                                       *
*                                                                                       *
****************************************************************************************/
static
bool
on_leak_buffer(
    uint8_t* buffer,
    uint8_t size
)
{
    size_t counter = 0;

    // Simply prints out the buffer (non-NUL terminated)
    for (counter = 0; counter < size; counter++)
    {
        (void)putchar(buffer[counter]);
    }    

    // Returns true
    return true;
}

/****************************************************************************************
*                                                                                       *
*  Function:   parent_proc                                                              *
*  Purpose:    Simulates the measuring process as the parent process.                   *
*  Parameters: - pid - The pid of the leaker to monitor.                                *
*                                                                                       *
****************************************************************************************/
static
void
parent_proc(
    pid_t pid
)
{
    // Start measuring
    measure(pid, on_leak_sync, on_leak_buffer);
}


/****************************************************************************************
*                                                                                       *
*  Function:   main                                                                     *
*  Purpose:    Main routine.                                                            *
*  Parameters: - argc - The number of arguments. We expect one - the buffer to leak.    *
*              - argv - The arguments. We expect one - the buffer to leak.              *
*  Returns:    Zero upon success, non-zero upon failure.                                *
*                                                                                       *
****************************************************************************************/
int
main(
    int argc,
    char** argv
)
{
    int result = -1;
    size_t buffer_len = 0;
    pid_t pid = 0;

    // Parse arguments
    if (2 != argc)
    {
        fprintf(stderr, "Insufficient arguments - please supply a string to leak.\n");
        goto cleanup;
    }

    // Validate length
    buffer_len = strlen(argv[1]);
    if (0xFF < buffer_len)
    {
        fprintf(stderr, "Buffer to leak is too large.\n");
        goto cleanup;
    }

    // Fork for demonstration purposes
    pid = fork();
    if (0 > pid)
    {
        fprintf(stderr, "Failed forking (errno=%d).\n", errno);
        goto cleanup;
    }
    if (0 == pid)
    {
        child_proc((uint8_t*)argv[1], (uint8_t)buffer_len);
    }
    else
    {
        parent_proc(pid);
    }

cleanup:

    // Return result
    return result;
}

