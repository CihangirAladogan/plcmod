"""
Modbus TCP Simulator - Simulates PLC for Task 1 & Task 2
Supports FC6/FC16 (Write) and FC3/FC4/FC1/FC2 (Read)
"""
try:
    # pymodbus 3.x imports
    from pymodbus.server import StartTcpServer  # type: ignore
    from pymodbus.datastore import (  # type: ignore
        ModbusSequentialDataBlock,
        ModbusDeviceContext,
        ModbusServerContext
    )
    from pymodbus import ModbusDeviceIdentification  # type: ignore
except ImportError as e:
    print(f"ERROR: pymodbus not installed or import failed: {e}")
    print("Please install pymodbus: pip install pymodbus")
    exit(1)

import logging
import threading
import time
import sys

# Configure logging
logging.basicConfig()
log = logging.getLogger()
log.setLevel(logging.INFO)

# ==================== REGISTER MAP ====================
# Holding Registers (4x) - Task 1: Write operations
# 40021: Chlorine Setpoint (Critical - Task 1)
# 40030: Pump State
# 40031: Valve State
# 40032: Flow Rate Setpoint

# Input Registers (3x) - Task 2: Read operations
# 30001: Temperature Sensor
# 30002: Pressure Sensor
# 30003: Flow Rate Sensor
# 30004: Turbidity Sensor

# Coils (0x) - Task 2: Read operations
# 00001: Chlorine Injection Enable
# 00002: Pump Enable
# 00003: Alarm Status

# Discrete Inputs (1x) - Task 2: Read operations
# 10001: Emergency Stop
# 10002: Maintenance Mode

class ModbusSimulator:
    def __init__(self, machine_id=1):
        """
        Initialize Modbus Simulator for a specific machine
        machine_id: 1-8 (CNC-01, CNC-02, WELD-01, WELD-02, ASM-01, ASM-02, QC-01, PACK-01)
        """
        print(f"\n=== Initializing Modbus Simulator for Machine {machine_id} ===")
        sys.stdout.flush()
        self.machine_id = machine_id
        # Machine mapping: 1=CNC-01, 2=CNC-02, 3=WELD-01, 4=WELD-02, 5=ASM-01, 6=ASM-02, 7=QC-01, 8=PACK-01
        machine_names = ['CNC-01', 'CNC-02', 'WELD-01', 'WELD-02', 'ASM-01', 'ASM-02', 'QC-01', 'PACK-01']
        self.machine_name = machine_names[machine_id - 1] if machine_id <= 8 else f'Machine-{machine_id}'
        print(f"Machine Name: {self.machine_name}")
        sys.stdout.flush()
        
        # Initialize data blocks
        # Holding Registers (FC3/FC6/FC16) - Address 0-99 maps to 40001-40100
        # Create register array with initial values
        register_values = [0] * 100
        
        # Set initial values for this specific machine
        # Machine-specific register offsets (machine_id - 1)
        reg_offset = machine_id - 1
        
        # Default values for each machine type
        default_values = {
            1: {'load': 85, 'temp': 450, 'vibration': 23, 'status': 1},  # CNC-01
            2: {'load': 82, 'temp': 480, 'vibration': 21, 'status': 1},  # CNC-02
            3: {'load': 91, 'temp': 620, 'vibration': 35, 'status': 1},  # WELD-01
            4: {'load': 65, 'temp': 780, 'vibration': 52, 'status': 1},  # WELD-02
            5: {'load': 85, 'temp': 380, 'vibration': 18, 'status': 1},  # ASM-01
            6: {'load': 79, 'temp': 420, 'vibration': 15, 'status': 1},  # ASM-02
            7: {'load': 70, 'temp': 280, 'vibration': 5, 'status': 1},   # QC-01
            8: {'load': 0, 'temp': 250, 'vibration': 2, 'status': 0}     # PACK-01
        }
        
        values = default_values.get(machine_id, {'load': 0, 'temp': 250, 'vibration': 2, 'status': 0})
        
        # Set machine-specific registers in the array BEFORE creating the data block
        # Load register: 40030 + reg_offset (e.g., Machine 1 = address 29, Machine 2 = address 30)
        register_values[29 + reg_offset] = values['load']
        # Temperature register: 40040 + reg_offset
        register_values[39 + reg_offset] = values['temp']
        # Vibration register: 40050 + reg_offset
        register_values[49 + reg_offset] = values['vibration']
        # Chlorine Setpoint (shared)
        register_values[20] = 50  # 40021: Chlorine Setpoint = 50
        
        # Now create the data block with pre-populated values
        holding_registers = ModbusSequentialDataBlock(0, register_values)
        
        # Debug: Print initial register values
        print(f"\n[{self.machine_name}] Initial Register Values:")
        print(f"  Load (address 29+{reg_offset}={29+reg_offset}): {register_values[29+reg_offset]}")
        print(f"  Temp (address 39+{reg_offset}={39+reg_offset}): {register_values[39+reg_offset]}")
        print(f"  Vibration (address 49+{reg_offset}={49+reg_offset}): {register_values[49+reg_offset]}")
        print(f"  Chlorine (address 20): {register_values[20]}\n")
        sys.stdout.flush()
        
        # Input Registers (FC4) - Address 0-99 maps to 30001-30100
        # Note: Modbus registers store integers, so we multiply by 10 for decimal precision
        input_registers = ModbusSequentialDataBlock(0, [0] * 100)
        input_registers.setValues(0, [450])   # 30001: Temperature = 45.0°C (stored as 450, divide by 10)
        input_registers.setValues(1, [62])    # 30002: Pressure = 6.2 bar (stored as 62, divide by 10)
        input_registers.setValues(2, [125])   # 30003: Flow Rate = 12.5 L/min (stored as 125, divide by 10)
        input_registers.setValues(3, [21])    # 30004: Turbidity = 2.1 NTU (stored as 21, divide by 10)
        
        # Coils (FC1/FC5) - Address 0-99 maps to 00001-00100
        # Machine status coil for this specific machine
        coil_values = [0] * 100
        # Set status coil for this machine (00001-00008)
        coil_values[reg_offset] = values['status']  # Machine status coil
        coils = ModbusSequentialDataBlock(0, coil_values)
        
        # Discrete Inputs (FC2) - Address 0-99 maps to 10001-10100
        discrete_inputs = ModbusSequentialDataBlock(0, [0] * 100)
        discrete_inputs.setValues(0, [0])  # 10001: Emergency Stop = OFF
        discrete_inputs.setValues(1, [0])  # 10002: Maintenance Mode = OFF
        
        # Create device context (pymodbus 3.x uses ModbusDeviceContext instead of ModbusSlaveContext)
        self.device_context = ModbusDeviceContext(
            di=discrete_inputs,      # Discrete Inputs
            co=coils,                 # Coils
            hr=holding_registers,     # Holding Registers
            ir=input_registers        # Input Registers
        )
        
        # Create server context (Unit ID 1)
        # pymodbus 3.x uses 'devices' instead of 'slaves'
        self.server_context = ModbusServerContext(devices={1: self.device_context}, single=False)
        
        # CRITICAL: Set register values AFTER creating context (pymodbus 3.x issue)
        print(f"\n[{self.machine_name}] Setting register values after context creation...")
        sys.stdout.flush()
        self.device_context.setValues(3, 29 + reg_offset, [values['load']])  # FC3 = Holding Registers
        self.device_context.setValues(3, 39 + reg_offset, [values['temp']])  # FC3 = Holding Registers
        self.device_context.setValues(3, 49 + reg_offset, [values['vibration']])  # FC3 = Holding Registers
        self.device_context.setValues(3, 20, [50])  # Chlorine Setpoint (FC3 = Holding Registers)
        self.device_context.setValues(1, reg_offset, [values['status']])  # FC1 = Coils (not FC2!)
        
        # Verify values were set
        print(f"Verification after setValues:")
        print(f"  Load (address {29+reg_offset}): {self.device_context.getValues(3, 29+reg_offset, 1)}")
        print(f"  Temp (address {39+reg_offset}): {self.device_context.getValues(3, 39+reg_offset, 1)}")
        print(f"  Vibration (address {49+reg_offset}): {self.device_context.getValues(3, 49+reg_offset, 1)}")
        print(f"  Coil (address {reg_offset}): {self.device_context.getValues(1, reg_offset, 1)}\n")
        sys.stdout.flush()
        
        # Device identification
        self.identity = ModbusDeviceIdentification()
        self.identity.VendorName = 'SCADA_PLC_Simulator'
        self.identity.ProductCode = 'PLC_SIM_001'
        self.identity.VendorUrl = 'http://localhost'
        self.identity.ProductName = 'Water Treatment PLC'
        self.identity.ModelName = 'WT-PLC-2024'
        self.identity.MajorMinorRevision = '1.0.0'
        
        self.running = False
        
    def start(self, host='0.0.0.0', port=502):
        """Start Modbus TCP server"""
        reg_offset = self.machine_id - 1
        print("=" * 60)
        print(f"MODBUS TCP SIMULATOR - {self.machine_name}")
        print("=" * 60)
        print(f"Starting Modbus server on {host}:{port}")
        print(f"Machine ID: {self.machine_id} ({self.machine_name})")
        print("\nRegister Map for this machine:")
        print("  Holding Registers (FC3/FC6/FC16):")
        print(f"    40021: Chlorine Setpoint (Critical)")
        print(f"    400{30 + reg_offset}: Machine Load (0-100%)")
        print(f"    400{40 + reg_offset}: Machine Temperature (value/10 = °C)")
        print(f"    400{50 + reg_offset}: Machine Vibration (value/10 = mm/s)")
        print("\n  Input Registers (FC4):")
        print("    30001: Temperature Sensor")
        print("    30002: Pressure Sensor")
        print("    30003: Flow Rate Sensor")
        print("    30004: Turbidity Sensor")
        print("\n  Coils (FC1/FC5):")
        print(f"    0000{self.machine_id}: Machine Status (0=Idle, 1=Running)")
        print("\n  Discrete Inputs (FC2):")
        print("    10001: Emergency Stop")
        print("    10002: Maintenance Mode")
        print("\nVulnerability: No authentication required")
        print("Any client can read/write to all registers")
        print("=" * 60)
        
        self.running = True
        
        # Start monitoring thread
        monitor_thread = threading.Thread(target=self.monitor_registers, daemon=True)
        monitor_thread.start()
        
        try:
            StartTcpServer(
                context=self.server_context,
                identity=self.identity,
                address=(host, port)
            )
        except KeyboardInterrupt:
            print("\nShutting down Modbus server...")
            self.running = False
    
    def monitor_registers(self):
        """Monitor register changes and log them"""
        last_values = {}
        
        while self.running:
            try:
                # Check holding registers (using device_context instead of slave_context)
                hr_values = self.device_context.getValues(3, 20, 1)  # 40021
                if 20 not in last_values or last_values[20] != hr_values[0]:
                    print(f"[ALERT] Register 40021 (Chlorine Setpoint) changed to: {hr_values[0]}")
                    last_values[20] = hr_values[0]
                
                hr_values = self.device_context.getValues(3, 29, 1)  # 40030
                if 29 not in last_values or last_values[29] != hr_values[0]:
                    print(f"[ALERT] Register 40030 (Pump State) changed to: {hr_values[0]}")
                    last_values[29] = hr_values[0]
                
                # Simulate sensor updates
                import random
                temp = 45 + random.uniform(-2, 2)
                pressure = 6.2 + random.uniform(-0.3, 0.3)
                flow = 12.5 + random.uniform(-1, 1)
                
                self.device_context.setValues(4, 0, [int(temp * 10)])      # 30001
                self.device_context.setValues(4, 1, [int(pressure * 10)]) # 30002
                self.device_context.setValues(4, 2, [int(flow * 10)])       # 30003
                
                time.sleep(2)
            except Exception as e:
                pass

if __name__ == '__main__':
    import sys
    # Get machine_id, port, and IP from command line arguments
    machine_id = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    port = int(sys.argv[2]) if len(sys.argv) > 2 else (501 + machine_id)  # Default: 502, 503, 504, etc.
    
    # IP mapping: Each machine gets a different IP (192.168.100.101-108)
    ip_mapping = {
        1: '192.168.100.101',  # CNC-01
        2: '192.168.100.102',  # CNC-02
        3: '192.168.100.103',  # WELD-01
        4: '192.168.100.104',  # WELD-02
        5: '192.168.100.105',  # ASM-01
        6: '192.168.100.106',  # ASM-02
        7: '192.168.100.107',  # QC-01
        8: '192.168.100.108'   # PACK-01
    }
    
    # Get IP from command line or use mapping
    if len(sys.argv) > 3:
        host = sys.argv[3]
    else:
        host = ip_mapping.get(machine_id, '0.0.0.0')
    
    simulator = ModbusSimulator(machine_id=machine_id)
    simulator.start(host=host, port=port)

