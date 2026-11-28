find_package(OpenSSL REQUIRED)

foreach(target vlse_protocol_benchmark vlse_list_benchmark)
    add_executable(${target} vlse_protocol_benchmark.cpp)
    target_include_directories(${target} PRIVATE
        ${PROJECT_SOURCE_DIR}/common/include
        ${PROJECT_SOURCE_DIR}/paired_vlse/include
        ${PROJECT_SOURCE_DIR}/Vacuum-Filter)
    target_link_libraries(${target} PRIVATE vlse_ntl_oprf OpenSSL::Crypto)
    add_test(NAME ${target}_smoke COMMAND ${target}
        --keywords 256 --queries 8 --dmax 20 --seed 7)
endforeach()
target_compile_definitions(vlse_list_benchmark PRIVATE VLSE_LIST_GCM=1)

foreach(target authenticated_results_test list_aead_test)
    add_executable(${target} ${target}.cpp)
    target_include_directories(${target} PRIVATE
        ${PROJECT_SOURCE_DIR}/common/include
        ${PROJECT_SOURCE_DIR}/paired_vlse/include
        ${PROJECT_SOURCE_DIR}/Vacuum-Filter)
    target_link_libraries(${target} PRIVATE vlse_ntl_oprf OpenSSL::Crypto)
    add_test(NAME ${target} COMMAND ${target})
endforeach()
