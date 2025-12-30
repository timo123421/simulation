import math
import random
import statistics
from dataclasses import dataclass

# -----------------------------------------------------------------------------
# Configuration & Calibration Data
# -----------------------------------------------------------------------------

@dataclass
class CalibrationPoint:
    """Represents cyber risk parameters for a specific year."""
    year: int
    cve_total: int
    kev_additions: int
    breaches_us: int
    dwell_days: float
    breakout_minutes: float
    share_exploit: float   # 0..1
    share_creds: float     # 0..1
    share_phish: float     # 0..1
    share_ransom: float    # 0..1

# Calibration data based on 2011-2025 trends
CALIBRATION_DATA = [
    CalibrationPoint(2011,  6420,   0, 1200, 90, 240, 0.08, 0.35, 0.20, 0.05),
    CalibrationPoint(2012,  5949,   0, 1250, 85, 220, 0.08, 0.35, 0.20, 0.05),
    CalibrationPoint(2013,  5142,   0, 1300, 80, 200, 0.09, 0.34, 0.20, 0.06),
    CalibrationPoint(2014,  4639,   0, 1400, 70, 180, 0.10, 0.33, 0.19, 0.07),
    CalibrationPoint(2015,  4150,   0, 1500, 60, 150, 0.10, 0.32, 0.19, 0.08),
    CalibrationPoint(2016,  5732,   0, 1700, 45, 120, 0.11, 0.32, 0.18, 0.10),
    CalibrationPoint(2017,  5673,   0, 1550, 40, 110, 0.11, 0.31, 0.18, 0.12),
    CalibrationPoint(2018,  7322,   0, 1400, 38, 100, 0.12, 0.30, 0.17, 0.13),
    CalibrationPoint(2019,  6885,   0, 1550, 35,  95, 0.12, 0.30, 0.17, 0.14),
    CalibrationPoint(2020,  6708,   0, 1850, 30,  90, 0.12, 0.30, 0.17, 0.16),
    CalibrationPoint(2021, 20161, 320, 2200, 25,  85, 0.13, 0.29, 0.16, 0.18),
    CalibrationPoint(2022, 25059, 555, 2750, 16,  79, 0.13, 0.28, 0.16, 0.20),
    CalibrationPoint(2023, 28961, 187, 3202, 10,  62, 0.14, 0.31, 0.15, 0.32),
    CalibrationPoint(2024, 40077, 186, 3158, 10,  62, 0.14, 0.31, 0.15, 0.32),
    CalibrationPoint(2025, 35448, 200, 3000, 11,  65, 0.14, 0.30, 0.15, 0.31),
]

def initialize_calibration_map():
    """Interpolates historical data (2000-2010) to create a full timeline."""
    by_year = {c.year: c for c in CALIBRATION_DATA}
    
    # Define baselines for early 2000s
    start_point = CalibrationPoint(2000, 1500, 0, 400, 120, 300, 0.05, 0.30, 0.25, 0.02)
    end_point = by_year[2011]

    # Linear interpolation helper
    def lerp(start, end, t):
        return start * (1 - t) + end * t

    for year in range(2000, 2011):
        t = (year - 2000) / (2011 - 2000)
        by_year[year] = CalibrationPoint(
            year=year,
            cve_total=int(lerp(start_point.cve_total, end_point.cve_total, t)),
            kev_additions=0,
            breaches_us=int(lerp(start_point.breaches_us, 1200, t)),
            dwell_days=lerp(start_point.dwell_days, end_point.dwell_days, t),
            breakout_minutes=lerp(start_point.breakout_minutes, end_point.breakout_minutes, t),
            share_exploit=lerp(start_point.share_exploit, end_point.share_exploit, t),
            share_creds=lerp(start_point.share_creds, end_point.share_creds, t),
            share_phish=lerp(start_point.share_phish, end_point.share_phish, t),
            share_ransom=lerp(start_point.share_ransom, end_point.share_ransom, t),
        )
    return by_year

# Global lookup map
CALIBRATION_MAP = initialize_calibration_map()


# -----------------------------------------------------------------------------
# Simulation Engine
# -----------------------------------------------------------------------------

class CyberSystem:
    def __init__(self, name, use_red_team=False, asset_mix="mixed", red_team_interval=14, seed=None):
        self.name = name
        self.use_red_team = use_red_team
        self.red_team_interval = red_team_interval
        
        if seed is not None:
            random.seed(seed)

        # Initial System State
        self.security_health = 100.0
        self.complacency = 1.0
        self.exposure = 0.0
        self.breach_count = 0
        self.history = []

        # Remediation dynamics (Half-life based on asset type)
        if asset_mix == "windows":
            self.base_half_life = 36.0 
        elif asset_mix == "appliances":
            self.base_half_life = 369.0
        else:
            self.base_half_life = 90.0
            
        self.base_rho = math.log(2) / self.base_half_life

    def _get_year_params(self, day_idx, start_year):
        current_year = start_year + (day_idx // 365)
        current_year = min(max(current_year, 2000), 2025)
        return CALIBRATION_MAP[current_year]

    def _calculate_attempt_rate(self, params):
        """Normalizes daily attempt rate based on historical breach volume."""
        series = [CALIBRATION_MAP[y].breaches_us for y in range(2005, 2026)]
        min_b, max_b = min(series), max(series)
        
        normalized_load = (params.breaches_us - min_b) / (max_b - min_b + 1e-9)
        # Baseline 0.2 attempts/day + up to 1.0 variable based on global threat level
        return 0.2 + 1.0 * normalized_load

    def _calculate_severity_mean(self, params):
        """Calculates attack severity based on breakout time and ransomware prevalence."""
        inv_breakout = 1.0 / max(params.breakout_minutes, 1.0)
        return 55 + 800 * inv_breakout + 25 * params.share_ransom

    def _update_exposure(self, params, red_team_active=False):
        """Updates vulnerability exposure using inflow/outflow differential equation."""
        kev_weight = params.kev_additions / max(params.cve_total, 1)
        
        # Inflow: New vulnerabilities appearing
        inflow = 0.5 * params.cve_total / 365 * (0.2 + 0.8 * kev_weight)
        
        # Outflow: Remediation (slowed by complacency, boosted by red team)
        rho = self.base_rho * (1.0 / self.complacency)
        if red_team_active:
            rho *= 2.0
            
        self.exposure = max(0.0, self.exposure + inflow - rho * self.exposure)

    def _update_health(self, params):
        """Recalculates system health based on current exposure and dwell time."""
        dwell_reference = 30.0
        health = 100 - 6.0 * math.log1p(self.exposure) + 10.0 * (dwell_reference / params.dwell_days)
        self.security_health = min(100.0, max(0.0, health))

    def _update_complacency(self, incident_occurred, params):
        """Adjusts organizational complacency based on recent events."""
        if incident_occurred:
            # Internal detection capability improves reaction
            internal_detect_share = 0.46 if params.year >= 2023 else 0.35
            self.complacency = max(1.0, self.complacency - 0.3 * internal_detect_share)
        else:
            # Drift into complacency if quiet
            self.complacency += 0.02

    def tick(self, day_idx, start_year):
        """Simulates one day of operations."""
        params = self._get_year_params(day_idx, start_year)
        
        # Check for scheduled Red Team exercise
        red_team_event = False
        if self.use_red_team and (day_idx % self.red_team_interval == 0):
            red_team_event = True
            self.complacency = 1.0 # Reset complacency
            
        # Update System State
        self._update_exposure(params, red_team_active=red_team_event)
        self._update_health(params)
        
        # Process Threats
        lambda_rate = self._calculate_attempt_rate(params)
        
        # Poisson approximation for number of attempts
        attempts = int(lambda_rate) + (1 if random.random() < lambda_rate - int(lambda_rate) else 0)
        
        incident_occurred = False
        for _ in range(max(1, attempts)):
            mean_severity = self._calculate_severity_mean(params)
            severity = random.gauss(mean_severity, 12.0)
            
            if severity > self.security_health:
                incident_occurred = True
                self.breach_count += 1
                
                # Incident Response effects
                self.exposure = max(0.0, self.exposure * 0.95) # Emergency patching
                self.security_health = min(100.0, self.security_health + 3.0) # Heightened alert
                break
                
        self._update_complacency(incident_occurred, params)
        self.history.append(self.security_health)


# -----------------------------------------------------------------------------
# Main Execution
# -----------------------------------------------------------------------------

def run_simulation(days=365, start_year=2024, seed=42):
    control_system = CyberSystem("Baseline", use_red_team=False, seed=seed)
    test_system = CyberSystem("RedTeam_Active", use_red_team=True, seed=seed)
    
    for day in range(days):
        control_system.tick(day, start_year)
        test_system.tick(day, start_year)
        
    def get_stats(sys):
        return {
            "System": sys.name,
            "Final Health": round(sys.security_health, 2),
            "Avg Health": round(statistics.mean(sys.history), 2),
            "Total Breaches": sys.breach_count
        }
        
    return get_stats(control_system), get_stats(test_system)

if __name__ == "__main__":
    baseline, red_team = run_simulation(days=365, start_year=2024)
    
    print("-" * 40)
    print(f"Simulation Results (Year: {2024})")
    print("-" * 40)
    print(f"Control Group: {baseline}")
    print(f"Experimental:  {red_team}")
    print("-" * 40)
