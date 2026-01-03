@echo off
echo ========================================
echo Starting All SCADA Services
echo ========================================
echo.

echo Starting Modbus Servers for all machines...
echo.
REM Start each machine on a different IP and port
start "Modbus CNC-01" cmd /k "cd modbus_sim && python modbus_server.py 1 502 192.168.100.101"
timeout /t 1 /nobreak >nul
start "Modbus CNC-02" cmd /k "cd modbus_sim && python modbus_server.py 2 503 192.168.100.102"
timeout /t 1 /nobreak >nul
start "Modbus WELD-01" cmd /k "cd modbus_sim && python modbus_server.py 3 504 192.168.100.103"
timeout /t 1 /nobreak >nul
start "Modbus WELD-02" cmd /k "cd modbus_sim && python modbus_server.py 4 505 192.168.100.104"
timeout /t 1 /nobreak >nul
start "Modbus ASM-01" cmd /k "cd modbus_sim && python modbus_server.py 5 506 192.168.100.105"
timeout /t 1 /nobreak >nul
start "Modbus ASM-02" cmd /k "cd modbus_sim && python modbus_server.py 6 507 192.168.100.106"
timeout /t 1 /nobreak >nul
start "Modbus QC-01" cmd /k "cd modbus_sim && python modbus_server.py 7 508 192.168.100.107"
timeout /t 1 /nobreak >nul
start "Modbus PACK-01" cmd /k "cd modbus_sim && python modbus_server.py 8 509 192.168.100.108"
timeout /t 2 /nobreak >nul

echo Starting Security Monitor...
start "Security Monitor" cmd /k "cd monitor && python monitor.py"
timeout /t 2 /nobreak >nul

echo Starting Vulnerable SCADA Server...
start "Vulnerable SCADA" cmd /k "cd vuln && python app.py"
timeout /t 2 /nobreak >nul

echo Starting Patched SCADA Server...
start "Patched SCADA" cmd /k "cd patched && python app.py"
timeout /t 2 /nobreak >nul

echo.
echo ========================================
echo All services started!
echo ========================================
echo.
echo Modbus Servers:
echo   CNC-01:   192.168.100.101:502
echo   CNC-02:   192.168.100.102:503
echo   WELD-01:  192.168.100.103:504
echo   WELD-02:  192.168.100.104:505
echo   ASM-01:   192.168.100.105:506
echo   ASM-02:   192.168.100.106:507
echo   QC-01:    192.168.100.107:508
echo   PACK-01:  192.168.100.108:509
echo.
echo Web Services:
echo   Security Monitor:     http://localhost:5002
echo   Vulnerable SCADA:     http://localhost:5001
echo   Patched SCADA:        http://localhost:5003
echo.
pause

