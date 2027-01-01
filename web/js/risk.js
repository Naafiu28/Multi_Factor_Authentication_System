// The same sums as mfa/risk.py.

export const POINTS = { newDevice: 35, newNetwork: 25, someFailures: 15, manyFailures: 40, oddHour: 15 };
export const ASK = 25, CAREFUL = 60;

export function assess({ knownDevice, knownNetwork, failures, usualHour }) {
  const reasons = [];
  if (!knownDevice) reasons.push({ points: POINTS.newDevice, why: "A device we haven't seen" });
  if (!knownNetwork) reasons.push({ points: POINTS.newNetwork, why: "A network we haven't seen" });
  if (failures >= 3) reasons.push({ points: POINTS.manyFailures, why: `${failures} wrong tries in the last hour` });
  else if (failures > 0) reasons.push({ points: POINTS.someFailures, why: failures === 1 ? 'A wrong try in the last hour' : `${failures} wrong tries in the last hour` });
  if (!usualHour) reasons.push({ points: POINTS.oddHour, why: 'An unusual time of day' });
  const score = Math.min(100, reasons.reduce((sum, reason) => sum + reason.points, 0));
  return { score, level: score >= CAREFUL ? 'high' : score >= ASK ? 'medium' : 'low', reasons };
}

export function isUsualHour(hour, past) {
  if (past.length < 5) return true;
  const apart = (a, b) => (((a - b) % 24) + 24) % 24;
  return past.some((other) => Math.min(apart(hour, other), apart(other, hour)) <= 3);
}
