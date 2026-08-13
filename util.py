from datetime import datetime
import sys


BASH_RED        = '\033[1;31m'
BASH_LIGHT_RED  = '\033[0;31m'
BASH_YELLOW     = '\033[0;33m'
BASH_GREEN      = '\033[0;32m'
BASH_LIGHT_BLUE = '\033[1;34m'
BASH_WHITE      = '\033[1;37m'
BASH_NOCOLOR    = '\033[0m'


LOG_LEVELS = {
    'fatal': 0,
    'error': 1,
    'warn':  2,
    'info':  3,
    'debug': 4,
    'trace': 5
}


_LOG_LEVEL = 'info'


LOG_LEVEL_HELP_MESSAGE = f'Recognized log levels are: {",".join(LOG_LEVELS.keys())}.'


def set_log_level(level):
    if level not in LOG_LEVELS:
        log_fatal(
            f'set_log_level(level): invalid log level "{level}".'
         + f' {LOG_LEVEL_HELP_MESSAGE}'
        )

    global _LOG_LEVEL
    _LOG_LEVEL=level


def log_msg(m, color, level_name = 'INFO'):
    date = datetime.now().astimezone().isoformat()
    return f'{color}[{date}] [{level_name}] {m}{BASH_NOCOLOR}'


def log_fatal(m='', color = None):
    log_color = color or BASH_RED
    print(log_msg(m, log_color, level_name='FATAL'))
    sys.exit(1)


def log_error(m='', color = None):
    if LOG_LEVELS[_LOG_LEVEL] >= 1:
        log_color = color or BASH_LIGHT_RED
        print(log_msg(m, log_color, level_name='ERROR'))


def log_warn(m='', color = None):
    if LOG_LEVELS[_LOG_LEVEL] >= 2:
        log_color = color or BASH_YELLOW
        print(log_msg(m, log_color, level_name='WARN'))


def log_info(m='', color = None):
    if LOG_LEVELS[_LOG_LEVEL] >= 3:
        log_color = color or BASH_GREEN
        print(log_msg(m, log_color, level_name='INFO'))


def log_debug(m='', color = None):
    if LOG_LEVELS[_LOG_LEVEL] >= 4:
        log_color = color or BASH_LIGHT_BLUE
        print(log_msg(m, log_color, level_name='DEBUG'))


def log_trace(m='', color = None):
    if LOG_LEVELS[_LOG_LEVEL] >= 5:
        log_color = color or BASH_WHITE
        print(log_msg(m, log_color, level_name='TRACE'))
