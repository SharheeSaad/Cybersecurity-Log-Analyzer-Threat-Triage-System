from abc import ABC, abstractmethod
from datetime import datetime


# Helper function to check if an IPv4 address is valid (e.g. 192.168.1.10)
def is_valid_ipv4(ip_address):
    parts = ip_address.strip().split(".")
    if len(parts) != 4:
        return False

    for part in parts:
        if not part.isdigit():
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        number = int(part)
        if number < 0 or number > 255:
            return False

    return True


# Helper function to check timestamp format (YYYY-MM-DD HH:MM:SS)
def is_valid_timestamp(timestamp):
    cleaned = timestamp.strip()
    if len(cleaned) != 19:
        return False
    try:
        datetime.strptime(cleaned, "%Y-%m-%d %H:%M:%S")
        return True
    except ValueError:
        return False


# Abstract Base Class (Demonstrates Abstraction & Encapsulation)
class SecurityEvent(ABC):
    VALID_STATUSES = ("OPEN", "TRIAGED", "ESCALATED", "RESOLVED")

    def __init__(self, event_id, timestamp, ip_address, status="OPEN"):
        # Private attributes (Encapsulation)
        self.__event_id = ""
        self.__timestamp = ""
        self.__ip_address = ""
        self.__risk_score = 0.0
        self.__status = "OPEN"

        # Use setters so every value gets validated on creation
        self.event_id = event_id
        self.timestamp = timestamp
        self.ip_address = ip_address
        self.status = status

    @property
    def event_id(self):
        return self.__event_id

    @event_id.setter
    def event_id(self, value):
        if not value or " " in value.strip():
            raise ValueError("Invalid event ID.")
        self.__event_id = value.strip()

    @property
    def timestamp(self):
        return self.__timestamp

    @timestamp.setter
    def timestamp(self, value):
        if not is_valid_timestamp(value):
            raise ValueError(f"Invalid timestamp: {value}")
        self.__timestamp = value.strip()

    @property
    def ip_address(self):
        return self.__ip_address

    @ip_address.setter
    def ip_address(self, value):
        if not is_valid_ipv4(value):
            raise ValueError(f"Invalid IPv4 address: {value}")
        self.__ip_address = value.strip()

    @property
    def risk_score(self):
        return self.__risk_score

    @risk_score.setter
    def risk_score(self, value):
        if value < 0 or value > 100:
            raise ValueError("Risk score must be between 0 and 100.")
        self.__risk_score = round(float(value), 2)

    @property
    def status(self):
        return self.__status

    @status.setter
    def status(self, value):
        cleaned = value.strip().upper()
        if cleaned not in self.VALID_STATUSES:
            raise ValueError(f"Invalid status: {value}")
        self.__status = cleaned

    @property
    def severity(self):
        if self.__risk_score >= 80:
            return "CRITICAL"
        elif self.__risk_score >= 60:
            return "HIGH"
        elif self.__risk_score >= 35:
            return "MEDIUM"
        return "LOW"

    def update_status(self):
        if self.risk_score >= 80:
            self.status = "ESCALATED"
        elif self.risk_score >= 60:
            self.status = "TRIAGED"

    @abstractmethod
    def calculate_risk_score(self):
        pass

    @abstractmethod
    def get_summary(self):
        pass

    @abstractmethod
    def is_failure(self):
        pass

    @abstractmethod
    def get_attack_stage(self):
        pass


# Subclass 1: Authentication / Login events (Inheritance & Polymorphism)
class LoginAttempt(SecurityEvent):
    PRIVILEGED_USERS = {"admin", "root", "administrator", "sysadmin", "dbadmin"}
    VALID_OUTCOMES = ("SUCCESS", "FAILURE")

    def __init__(self, event_id, timestamp, ip_address, username, outcome, failed_streak, status="OPEN"):
        super().__init__(event_id, timestamp, ip_address, status)
        self.username = username.strip()
        self.outcome = outcome.strip().upper()
        self.failed_streak = int(failed_streak)
        self.risk_score = self.calculate_risk_score()

    def calculate_risk_score(self):
        is_admin = self.username.lower() in self.PRIVILEGED_USERS

        if self.outcome == "SUCCESS":
            score = 10 + min(self.failed_streak * 5, 30)
            if is_admin and self.failed_streak > 0:
                score += 10
        else:
            score = 25 + min(self.failed_streak * 8, 60)
            if is_admin:
                score += 15

        return min(100, score)

    def get_summary(self):
        return f"Login {self.outcome} for user '{self.username}' (streak={self.failed_streak})"

    def is_failure(self):
        return self.outcome == "FAILURE"

    def get_attack_stage(self):
        if self.outcome == "FAILURE" and self.failed_streak >= 3:
            return "Brute Force Login"
        if self.outcome == "SUCCESS" and self.failed_streak >= 2:
            return "Compromised Login"
        return None


# Subclass 2: Network Firewall events (Inheritance & Polymorphism)
class FirewallAlert(SecurityEvent):
    VALID_PROTOCOLS = ("TCP", "UDP", "ICMP")
    VALID_ACTIONS = ("ALLOW", "BLOCK", "DROP", "DENY")
    HIGH_RISK_PORTS = {22, 23, 445, 1433, 3306, 3389, 5432, 6379, 4444}
    CRITICAL_PORTS = {23, 4444}

    def __init__(self, event_id, timestamp, ip_address, port, protocol, action, status="OPEN"):
        super().__init__(event_id, timestamp, ip_address, status)
        self.port = int(port)
        self.protocol = protocol.strip().upper()
        self.action = action.strip().upper()
        self.risk_score = self.calculate_risk_score()

    def calculate_risk_score(self):
        if self.action == "ALLOW":
            if self.port in self.CRITICAL_PORTS:
                score = 85
            elif self.port in self.HIGH_RISK_PORTS:
                score = 45
            else:
                score = 10
        else:
            base = 35 if self.action in {"DROP", "DENY"} else 30
            if self.port in self.CRITICAL_PORTS:
                score = base + 40
            elif self.port in self.HIGH_RISK_PORTS:
                score = base + 35
            else:
                score = base

        return min(100, score)

    def get_summary(self):
        return f"Firewall {self.action} on {self.protocol} port {self.port}"

    def is_failure(self):
        return self.action in ("BLOCK", "DROP", "DENY")

    def get_attack_stage(self):
        if self.action in ("BLOCK", "DROP", "DENY"):
            return "Firewall Scan"
        if self.action == "ALLOW" and self.port in self.HIGH_RISK_PORTS:
            return "Firewall Scan"
        return None


# Subclass 3: File Access events (Inheritance & Polymorphism)
class FileAccessEvent(SecurityEvent):
    VALID_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    def __init__(self, event_id, timestamp, ip_address, file_path, sensitivity_level, authorized, status="OPEN"):
        super().__init__(event_id, timestamp, ip_address, status)
        self.file_path = file_path.strip()
        self.sensitivity_level = sensitivity_level.strip().upper()
        self.authorized = authorized
        self.risk_score = self.calculate_risk_score()

    def calculate_risk_score(self):
        authorized_scores = {"LOW": 5, "MEDIUM": 15, "HIGH": 30, "CRITICAL": 40}
        unauthorized_scores = {"LOW": 45, "MEDIUM": 65, "HIGH": 85, "CRITICAL": 100}

        if self.authorized:
            return authorized_scores[self.sensitivity_level]
        return unauthorized_scores[self.sensitivity_level]

    def get_summary(self):
        label = "Authorized" if self.authorized else "UNAUTHORIZED"
        return f"{label} {self.sensitivity_level} file access: {self.file_path}"

    def is_failure(self):
        return not self.authorized

    def get_attack_stage(self):
        if not self.authorized:
            if self.sensitivity_level in ("HIGH", "CRITICAL"):
                return "Unauthorized Sensitive File Access"
            return "Unauthorized File Access"
        return None