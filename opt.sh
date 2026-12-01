iwasi=./ints2tinylut2zeek.wasm
out="./opt.wasm"

wasm-opt \
	-Oz \
	-o "${out}" \
	--enable-bulk-memory \
	--enable-nontrapping-float-to-int \
	--enable-simd \
	"${iwasi}"
