@echo off
rem UACF native-messaging launcher (com.udit.uacf). Chrome runs this .bat;
rem stdout is the native-messaging channel - never echo anything here.
rem Canonical DB/data root: %USERPROFILE%\Documents\UACF (override by
rem setting UACF_BROKER_DB in the environment before Chrome starts).
if not defined UACF_BROKER_DB set "UACF_BROKER_DB=%USERPROFILE%\Documents\UACF\uacf-broker.sqlite3"
py -3 "%~dp0uacf_native_host.py" %*
exit /b %ERRORLEVEL%
