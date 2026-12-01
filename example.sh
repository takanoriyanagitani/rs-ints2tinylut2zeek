#!/bin/bash

wsm="./ints2tinylut2zeek.wasm"

input_bytes_max=1048576
use_little_endian=true

run_wasi() {
	cat /dev/stdin |
		wasmtime \
			run \
			--env ENV_INPUT_BYTES_MAX=${input_bytes_max} \
			--env ENV_USE_LITTLE_ENDIAN=${use_little_endian} \
			"${wsm}"
}

input1() {
	(
		echo 3776 7637
		echo 0634 3406
		echo 0333 3303
		echo 0599 9905
		echo 3776 7637
		echo 0599 9905
		echo 0599 9905
	) |
		xxd -r -ps
}

echo printing indices...
input1 | run_wasi | zstdcat | od -t d1 -An
echo

echo printing raw...
input1 | run_wasi | xxd
echo

echo size of ints
input1 | run_wasi | tail --bytes=+5 | head --bytes=4 | od -t d4 -An
echo

echo ints
input1 | run_wasi | tail --bytes=+9 | head --bytes=16 | od -t x4 -An
echo
