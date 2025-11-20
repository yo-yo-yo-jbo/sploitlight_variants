/****************************************************************************************
*                                                                                       *
*  File:       leaker.h                                                                 *
*  Purpose:    Header file for CPU-based data leakage.                                  *
*                                                                                       *
****************************************************************************************/
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>

/****************************************************************************************
*                                                                                       *
*  Constant :  LEAK_START_SEQUENCE                                                      *
*  Purpose:    The start sequence for the leak. Helps synchronize clocks.               *
*  Remarks:    - Purposely represented as 10101010 in binary to synchronize well.       *
*              - Used when leaking bytes, unless indication is set to false.            *
*                                                                                       *
****************************************************************************************/
#define LEAK_START_SEQUENCE (0xAA)

/****************************************************************************************
*                                                                                       *
*  Constant :  LEAK_TIMESLICE_SECONDS                                                   *
*  Purpose:    The leak timeslice in seconds.                                           *
*  Remarks:    - Must be strictly positive.                                             *
*                                                                                       *
****************************************************************************************/
#define LEAK_TIMESLICE_SECONDS (1)

/****************************************************************************************
*                                                                                       *
*  Prototype:  pfn_on_sync                                                              *
*  Purpose:    Handles clock synchronization from the leakage.                          *
*  Returns:    Indication of whether to continue measurement.                           *
*                                                                                       *
****************************************************************************************/
typedef bool (*pfn_on_sync)(void);

/****************************************************************************************
*                                                                                       *
*  Prototype:  pfn_on_buffer                                                            *
*  Purpose:    Handles data received from leakage.                                      *
*  Parameters: - buffer - The leaked buffer.                                            *
*              - size - The size.                                                       *
*  Returns:    Indication of whether to continue measurement.                           *
*  Remarks:    - Buffer should be trated as read-only.                                  *
*              - Handler should return quickly and not block to proceed measurements.   *
*                                                                                       *
****************************************************************************************/
typedef bool (*pfn_on_buffer)(
    uint8_t* buffer,
    uint8_t size
);

/****************************************************************************************
*                                                                                       *
*  Function:   leak_bytes                                                               *
*  Purpose:    Leaks bytes via CPU stress (hi=grind CPU, lo=sleep).                     *
*  Parameters: - buffer - The buffer to leak.                                           *
*              - size - The size to leak.                                               *
*              - indicate_start - Whether to indicate LEAK_START_SEQUENCE or not.       *
*  Remarks:    - Leak format starts with the start indicator, unless requested not to.  *
*              - The leak then leaks the size (as a byte), following the bytes.         *
*              - Individual bytes are leaked starting their MSB.                        *
*              - To leak more than 255 bytes - use this function consecutively.         *
*                                                                                       *
****************************************************************************************/
void
leak_bytes(
    uint8_t* buffer,
    uint8_t size,
    bool indicate_start
);

/****************************************************************************************
*                                                                                       *
*  Function:   measure                                                                  *
*  Purpose:    Measures bytes leaked with leak_bytes by another process.                *
*  Parameters: - pid - The process to measure.                                          *
*              - sync_handler - The clock syncrhonization handler routine.              *
*              - buffer_handler - The buffer handler routine.                           *
*  Remarks:    - Function measures forever until process finishes or handler indicates. *
*              - We expect LEAK_START_SEQUENCE to be transmitted once at start of leak. *
*              - Xynchronization handler is optional (but buffer handler is mandatory). *
*                                                                                       *
****************************************************************************************/
void
measure(
    pid_t pid,
    pfn_on_sync sync_handler,
    pfn_on_buffer buffer_handler
);

