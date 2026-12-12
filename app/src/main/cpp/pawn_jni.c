#include <jni.h>
#include <stdio.h>
#include "sc.h"

JNIEXPORT jint JNICALL
Java_com_verzu_apkeditor_PawnCompiler_compileNative(
        JNIEnv *env, jobject thiz, jstring sourcePath,
        jstring includePath, jstring outputPath) {
    const char *source = (*env)->GetStringUTFChars(env, sourcePath, 0);
    const char *include = (*env)->GetStringUTFChars(env, includePath, 0);
    const char *output = (*env)->GetStringUTFChars(env, outputPath, 0);
    if (source == NULL || include == NULL || output == NULL) {
        if (source) (*env)->ReleaseStringUTFChars(env, sourcePath, source);
        if (include) (*env)->ReleaseStringUTFChars(env, includePath, include);
        if (output) (*env)->ReleaseStringUTFChars(env, outputPath, output);
        return -1;
    }

    char includeArg[4096];
    char outputArg[4096];
    snprintf(includeArg, sizeof(includeArg), "-i%s/", include);
    snprintf(outputArg, sizeof(outputArg), "-o%s", output);
    char *argv[] = {
        (char *)"pawncc",
        (char *)source,
        (char *)"-Z",
        (char *)"-O3",
        includeArg,
        outputArg
    };
    int result = pc_compile((int)(sizeof(argv) / sizeof(argv[0])), argv);

    (*env)->ReleaseStringUTFChars(env, sourcePath, source);
    (*env)->ReleaseStringUTFChars(env, includePath, include);
    (*env)->ReleaseStringUTFChars(env, outputPath, output);
    return result;
}
