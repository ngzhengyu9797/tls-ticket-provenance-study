#!/bin/sh
# Builds OpenSSL 3.5.10, liboqs and oqs-provider under ./ext, then the harness binary ./tk.
# Also builds the early-data policy client (edclient.c, edpolicy.h), which tk.c includes.
# Needs: git, gcc, make, perl, cmake, ninja.
set -e
cd "$(dirname "$0")"; mkdir -p ext; E="$PWD/ext"
[ -d "$E/ossl-src" ] || git clone --depth 1 -b openssl-3.5.10 https://github.com/openssl/openssl "$E/ossl-src"
[ -x "$E/ossl/bin/openssl" ] || (cd "$E/ossl-src" && ./Configure --prefix="$E/ossl" --libdir=lib no-docs no-tests && make -j"$(nproc)" && make install_sw)
[ -d "$E/liboqs" ] || (git clone https://github.com/open-quantum-safe/liboqs "$E/liboqs" && git -C "$E/liboqs" checkout d6f82bfb3b3b3e15e8f981045186565eeda386d7)
[ -f "$E/oqs/lib/liboqs.a" ] || (cmake -S "$E/liboqs" -B "$E/oqsbuild" -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_PREFIX="$E/oqs" \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_hqc_1;KEM_hqc_3;KEM_frodokem_640_aes;KEM_frodokem_976_aes" && ninja -C "$E/oqsbuild" install)
[ -d "$E/oqs-provider" ] || (git clone https://github.com/open-quantum-safe/oqs-provider "$E/oqs-provider" && git -C "$E/oqs-provider" checkout 976b509599a3051910881a82269281aff32061be)
[ -f "$E/ossl/lib/ossl-modules/oqsprovider.so" ] || (cmake -S "$E/oqs-provider" -B "$E/oqs-provider/_b" -GNinja -DOPENSSL_ROOT_DIR="$E/ossl" \
  -Dliboqs_DIR="$E/oqs/lib/cmake/liboqs" -DCMAKE_BUILD_TYPE=Release && ninja -C "$E/oqs-provider/_b" && cp "$E/oqs-provider/_b/lib/oqsprovider.so" "$E/ossl/lib/ossl-modules/")
gcc -O2 -w -o tk tk.c -I"$E/ossl/include" -L"$E/ossl/lib" -lssl -lcrypto -Wl,-rpath,"$E/ossl/lib"
echo "built ./tk"
