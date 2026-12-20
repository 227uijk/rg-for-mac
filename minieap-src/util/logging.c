/* -*- Mode: C; tab-width: 4; -*- */
/*
* 文件名称：logging.c
* 摘	要：MiniEAP日志功能
* 作	者：updateing@HUST
* 邮	箱：haotia@gmail.com
*/

#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

#include <fcntl.h>
#include <unistd.h>
#include "logging.h"

#define LOG_FORMAT_BUFFER_SIZE 1024
#define DEFAULT_LOG_FILE "/tmp/minieap.log"

static char* g_log_path = DEFAULT_LOG_FILE; // Log file path
static FILE* g_log_fp = NULL; // Log destination
static LOG_DEST g_dest = LOG_TO_CONSOLE;

static char* format_date_into(char* buf, size_t buf_size) {
	time_t time_tmp;
	struct tm time_s;

	time(&time_tmp);
	if (localtime_r(&time_tmp, &time_s) == NULL) {
		snprintf(buf, buf_size, "0000/00/00 00:00:00");
		return buf;
	}

	snprintf(buf, buf_size, "%d/%d/%d %d:%02d:%02d",
				time_s.tm_year + 1900, time_s.tm_mon + 1,
				time_s.tm_mday, time_s.tm_hour, time_s.tm_min, time_s.tm_sec);
	return buf;
}

/*
 * 打印一行文本
 */
static void print_raw_line(FILE* log_file, const char* log_format, va_list argptr) {
	if (log_file == NULL) {
		fprintf(stderr, "Internal error: Log destination is not set, printing to stdout!\n");
		log_file = stdout;
	}
	vfprintf(log_file, log_format, argptr);
}

/*
 * 打印一行日志并附加时间与调用点信息
 */
static void print_detail_line(FILE* log_file, const char* log_level,
                      const char* func_name, const char* log_format, va_list argptr) {
	char time_buffer[32];
	char format_buffer[LOG_FORMAT_BUFFER_SIZE];
    int _strlen;

    format_date_into(time_buffer, sizeof(time_buffer));
    if (func_name != NULL && func_name[0] != 0) {
	    snprintf(format_buffer, LOG_FORMAT_BUFFER_SIZE, "[%s][%s](%s) %s",
	            time_buffer, log_level, func_name, log_format);
	} else {
	    snprintf(format_buffer, LOG_FORMAT_BUFFER_SIZE, "[%s][%s] %s",
	             time_buffer, log_level, log_format);
	}

	/* Append a newline if not exist */
	_strlen = (int)strlen(format_buffer);
	if (_strlen > 0 && format_buffer[_strlen - 1] != '\n') {
	    if (_strlen + 1 < LOG_FORMAT_BUFFER_SIZE) {
	        format_buffer[_strlen] = '\n';
	        format_buffer[_strlen + 1] = 0;
	    } else {
	        format_buffer[LOG_FORMAT_BUFFER_SIZE - 2] = '\n';
	        format_buffer[LOG_FORMAT_BUFFER_SIZE - 1] = 0;
	    }
	}

	print_raw_line(log_file, format_buffer, argptr);
}

/*
 * 设置日志的目标，是打印到标准输出还是写入文件
 *
 * 注：写入文件时，将直接打开文件来写入，而不是reopen stdout到文件。
 * 故仍可以使用printf来直接打印到控制台（用户交互使用）
 */
void set_log_destination(LOG_DEST dst) {
    g_dest = dst;
}

/*
 * 按之前的目标设置来打印一行日志
 */
void print_log(const char* log_level, const char* func_name, const char* log_format, ...) {
	va_list argptr;

	va_start(argptr, log_format);
	print_detail_line(g_log_fp, log_level, func_name, log_format, argptr);
	va_end(argptr);
}

/*
 * 按之前的目标设置来打印一行文本，不添加时间标记
 */
void print_log_raw(const char* log_format, ...) {
	va_list argptr;

	va_start(argptr, log_format);
	print_raw_line(g_log_fp, log_format, argptr);
	va_end(argptr);
}

void start_log(void) {
	switch (g_dest) {
		case LOG_TO_CONSOLE:
			g_log_fp = stdout;
			break;
        case LOG_TO_FILE: {
            int log_flags = O_WRONLY | O_APPEND;
            if (getenv("MINIEAP_REQUIRE_EXISTING_FILES") == NULL) {
                log_flags |= O_CREAT;
            }
#ifdef O_NOFOLLOW
            log_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
            log_flags |= O_CLOEXEC;
#endif
            int log_fd = open(g_log_path, log_flags, 0644);
            g_log_fp = log_fd >= 0 ? fdopen(log_fd, "a") : NULL;
            if (g_log_fp == NULL && log_fd >= 0) {
                close(log_fd);
            }
            if (g_log_fp == NULL) {
			    g_log_fp = stdout;
			    g_dest = LOG_TO_CONSOLE;
			    PR_ERRNO("日志文件打开失败，将输出至控制台");
			}
			setvbuf(g_log_fp, NULL, _IOLBF, BUFSIZ);
			break;
        }
	}
}

void close_log(void) {
    if (g_log_fp != NULL && g_log_fp != stdout && g_log_fp != stderr) {
        fclose(g_log_fp);
    }
    g_log_fp = NULL;
}

void set_log_file_path(char* path) {
    g_log_path = path;
}
