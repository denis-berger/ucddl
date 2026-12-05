# The crypto of OpenSSL on a computer. On a device: crypto.h with PSA Crypto, mbedTLS or the AES of the chip
find_package(OpenSSL 3)
if(NOT OpenSSL_FOUND)
	message(STATUS "secure: no OpenSSL 3, not built")
	return()
endif()

ucddl_generate(secure.cddl - sec secure-msg)

add_executable(secure main.c secure.c crypto-openssl.c secure-msg.c)
target_link_libraries(secure ucddl OpenSSL::Crypto)
