// TKey framing, CDI-backed keys and touch-gated ECDSA signing.
#include "ecdsa.h"

#include <stdbool.h>
#include <string.h>
#include <tkey/io.h>
#include <tkey/led.h>
#include <tkey/proto.h>
#include <tkey/tk1_mem.h>
#include <tkey/touch.h>

enum {
    CMD_KEY = 1, RSP_KEY = 2, CMD_SIGN = 7, RSP_R = 8,
    CMD_IDENTITY = 9, RSP_IDENTITY = 10, RSP_S = 12,
    CASTOR_VERSION = 6, TOUCH_TIMEOUT = 30,
};

static uint8_t active_curve_id;
static uint8_t scalar[SCALAR_MAX];
static uint8_t public_point[1 + SCALAR_MAX];
static uint32_t public_key_ticks;
static uint32_t timer_hz;

static volatile uint32_t *const timer_value = (volatile uint32_t *)TK1_MMIO_TIMER_TIMER;
static volatile uint32_t *const timer_prescaler = (volatile uint32_t *)TK1_MMIO_TIMER_PRESCALER;
static volatile uint32_t *const timer_control = (volatile uint32_t *)TK1_MMIO_TIMER_CTRL;

// Start a countdown with one timer tick per cycle.
static void measure_start(void) {
    *timer_prescaler = 1;
    *timer_value = UINT32_MAX;
    *timer_control = 1u << TK1_MMIO_TIMER_CTRL_START_BIT;
}

// Read elapsed ticks and release the timer for the next operation.
static uint32_t measure_stop(void) {
    const uint32_t remaining = *timer_value;
    *timer_control = 1u << TK1_MMIO_TIMER_CTRL_STOP_BIT;
    return UINT32_MAX - remaining;
}

// Encode a timer value in the response byte order.
static void store_le32(uint8_t *output, uint32_t value) {
    for (size_t i = 0; i < sizeof(value); i++) {
        output[i] = (uint8_t)(value >> (8 * i));
    }
}

// Read exactly size bytes, across USB mode packet boundaries if necessary.
static bool receive(enum ioend transport, uint8_t *buffer, size_t size) {
    if (transport == IO_UART) {
        return uart_read(buffer, size, size) >= 0;
    }
    while (size > 0) {
        enum ioend endpoint;
        uint8_t available;
        if (readselect(IO_CDC, &endpoint, &available) < 0) {
            return false;
        }
        const size_t count = available < size ? available : size;
        if (count == 0 || read(endpoint, buffer, size, count) != (int)count) {
            return false;
        }
        buffer += count;
        size -= count;
    }
    return true;
}

// Send one padded response frame, or the protocol NOK frame.
static void reply(enum ioend transport, const struct frame_header *request,
                  uint8_t code, const uint8_t *data, size_t size) {
    uint8_t frame[1 + CMDLEN_MAXBYTES] = {0};
    enum cmdlen length = LEN_128;
    size_t payload_size = 128;
    if (code == 0) {
        length = LEN_1;
        payload_size = 1;
    } else if (code == RSP_IDENTITY) {
        length = LEN_32;
        payload_size = 32;
    }
    frame[0] = genhdr(request->id, request->endpoint, code == 0, length);
    frame[1] = code;
    if (size > 0) {
        memcpy(frame + 2, data, size);
    }
    write(transport, frame, 1 + payload_size);
}

// Derive and cache the sole key pair for this app instance.
static bool initialize_key(uint8_t id, const struct curve *curve) {
    const volatile uint32_t *cdi_words = (const volatile uint32_t *)TK1_MMIO_TK1_CDI_FIRST;
    led_set(LED_RED | LED_GREEN);
    uint8_t cdi[CDI_SIZE];
    for (size_t i = 0; i < CDI_SIZE / sizeof(uint32_t); i++) {
        const uint32_t word = cdi_words[i];
        for (size_t j = 0; j < sizeof(word); j++) {
            cdi[sizeof(word) * i + j] = (uint8_t)(word >> (8 * j));
        }
    }
    const size_t scalar_size = derive_key(curve, id, cdi, scalar);
    wipe(cdi, sizeof(cdi));
    if (scalar_size != curve->scalar_size) {
        wipe(scalar, sizeof(scalar));
        led_set(LED_RED);
        return false;
    }
    const br_ec_private_key key = {curve->id, scalar, curve->scalar_size};
    measure_start();
    const size_t key_size = public_key(&key, public_point);
    public_key_ticks = measure_stop();
    if (key_size != 1 + curve->scalar_size) {
        wipe(scalar, sizeof(scalar));
        led_set(LED_RED);
        return false;
    }
    active_curve_id = id;
    led_set(LED_BLUE);
    return true;
}

// Serve the identity, compressed public key or two fixed-width signature components.
static void handle(enum ioend transport, const struct frame_header *header,
                   const uint8_t *command) {
    if (header->endpoint == DST_SW && command[0] == CMD_IDENTITY && header->len == 1) {
        uint8_t identity[17] = {'t','k','1',' ','e','c','d','s', 1, 0, 0, 0};
        identity[16] = active_curve_id;
        store_le32(identity + 12, timer_hz);
        reply(transport, header, RSP_IDENTITY, identity, sizeof(identity));
        return;
    }
    const bool key_request = command[0] == CMD_KEY && header->len == 4;
    const bool sign_request = command[0] == CMD_SIGN && header->len == 128;
    if (header->endpoint != DST_SW || (!key_request && !sign_request)) {
        reply(transport, header, 0, NULL, 0);
        return;
    }
    const uint8_t id = command[1];
    const struct curve *curve = get_curve(id);
    if (curve == NULL || (active_curve_id != 0 && active_curve_id != id)) {
        reply(transport, header, 0, NULL, 0);
        return;
    }
    if (active_curve_id == 0 && (!key_request || !initialize_key(id, curve))) {
        reply(transport, header, 0, NULL, 0);
        return;
    }
    if (key_request) {
        uint8_t response[1 + SCALAR_MAX + sizeof(uint32_t)];
        const size_t key_size = 1 + curve->scalar_size;
        memcpy(response, public_point, key_size);
        store_le32(response + key_size, public_key_ticks);
        reply(transport, header, RSP_KEY, response, key_size + sizeof(uint32_t));
        return;
    }
    const br_ec_private_key key = {curve->id, scalar, curve->scalar_size};
    if (!touch_wait(LED_GREEN, TOUCH_TIMEOUT)) {
        reply(transport, header, 0, NULL, 0);
        return;
    }
    uint8_t signature[2 * SCALAR_MAX + sizeof(uint32_t)];
    measure_start();
    const size_t signature_size = sign_digest(curve, &key, command + 2, signature);
    const uint32_t signing_ticks = measure_stop();
    if (signature_size != 2 * curve->scalar_size) {
        wipe(signature, sizeof(signature));
        reply(transport, header, 0, NULL, 0);
        return;
    }
    reply(transport, header, RSP_R, signature, curve->scalar_size);
    store_le32(signature + signature_size, signing_ticks);
    reply(transport, header, RSP_S, signature + curve->scalar_size,
          curve->scalar_size + sizeof(uint32_t));
    wipe(signature, sizeof(signature));
}

// Configure TKey hardware and wait for the client to select a curve.
int main(void) {
    volatile uint32_t *monitor_first = (volatile uint32_t *)TK1_MMIO_TK1_CPU_MON_FIRST;
    volatile uint32_t *monitor_last = (volatile uint32_t *)TK1_MMIO_TK1_CPU_MON_LAST;
    volatile uint32_t *monitor_control = (volatile uint32_t *)TK1_MMIO_TK1_CPU_MON_CTRL;
    const volatile uint32_t *app_address = (const volatile uint32_t *)TK1_MMIO_TK1_APP_ADDR;
    const volatile uint32_t *app_size = (const volatile uint32_t *)TK1_MMIO_TK1_APP_SIZE;
    const volatile uint32_t *version = (const volatile uint32_t *)TK1_MMIO_TK1_VERSION;
    *monitor_first = *app_address + *app_size;
    *monitor_last = TK1_RAM_BASE + TK1_RAM_SIZE;
    *monitor_control = 1;

    const bool castor = *version >= CASTOR_VERSION;
    const enum ioend transport = castor ? IO_CDC : IO_UART;
    timer_hz = castor ? 24000000 : 18000000;
    if (transport == IO_CDC) {
        config_endpoints(IO_CDC);
    }
    led_set(LED_BLUE);
    for (;;) {
        uint8_t framing;
        uint8_t command[CMDLEN_MAXBYTES];
        struct frame_header header;
        if (receive(transport, &framing, 1) && parseframe(framing, &header) == 0 &&
            receive(transport, command, header.len)) {
            handle(transport, &header, command);
        }
    }
}
