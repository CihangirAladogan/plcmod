@echo off
echo ========================================
echo Setting up IP addresses for machines
echo ========================================
echo.
echo This script will add IP addresses to your network adapter.
echo You need to run this as Administrator!
echo.
pause

echo Adding IP addresses for each machine...
echo.

REM Add IP addresses for each machine (192.168.100.101-108)
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.101 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.102 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.103 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.104 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.105 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.106 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.107 255.255.255.0
netsh interface ip add address "Loopback Pseudo-Interface 1" 192.168.100.108 255.255.255.0

echo.
echo IP addresses added:
echo   CNC-01:   192.168.100.101
echo   CNC-02:   192.168.100.102
echo   WELD-01:  192.168.100.103
echo   WELD-02:  192.168.100.104
echo   ASM-01:   192.168.100.105
echo   ASM-02:   192.168.100.106
echo   QC-01:    192.168.100.107
echo   PACK-01:  192.168.100.108
echo.
echo You can now verify with: ipconfig
echo.
pause

