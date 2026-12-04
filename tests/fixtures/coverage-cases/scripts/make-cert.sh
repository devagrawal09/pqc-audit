#!/bin/sh
openssl req -x509 -newkey rsa:4096 -nodes -days 1 -subj /CN=test -out /dev/null -keyout /dev/null
