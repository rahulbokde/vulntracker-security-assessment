# Executive summary

VulnTracker stores each customer's list of security weaknesses that are not fixed yet. In the wrong hands, that list is a map of where each customer can be attacked. Before this review the application was not safe to expose to the internet: anyone could take over any user's account without even signing up, anyone who did sign up could read every customer's records, and users' passwords were written to log files in plain text. These problems are now fixed, each of these fixes is covered by an automatic test, and every change is now checked automatically for security problems. Three main risks remain. The largest is a companion notification service that is not safe to run, so it is kept switched off until it is rebuilt.

## Security posture before and after

The review found 20 weaknesses: 3 critical, 6 high, 6 medium and 5 low. All 3 critical and 4 of the 6 high ones are fixed in the main application. One of the critical fixes still needs a manual step: changing keys that were published with the code. The other 2 high ones are in the notification service. Overall, 11 weaknesses are fully fixed, 3 are partly fixed (one of them is the key change above) and 6 remain open, 4 of them in the notification service.

| Question | Before | After |
| -------- | ------ | ----- |
| Can an outsider take over any user's account? | Yes, without even signing up | No |
| Can anyone who signs up read other customers' records? | Yes, all of them | No, only their own |
| Are users' passwords written to log files? | Yes, in plain text | No |
| Are secret keys stored in the code? | Yes, and they were published | No. The one key the application needs comes from a secrets manager. The published ones still have to be changed |
| Can someone guess their way into a password-protected shared report? | Yes, with unlimited guesses | No, the link locks after 5 wrong passwords |
| Do working share links end up in the application's logs? | Yes | No |
| Does the main application use third-party software with known flaws? | Yes, 7 components | None known |
| Is the production setup locked down? | There was no production setup | Yes: minimal rights, and it can only talk to what it needs |
| Are changes checked automatically for security problems? | No | Yes, every change |
| Is there a limit on login attempts? | No | Not yet (risk 3 below) |

## Top three remaining risks

**1. The notification service is not safe to run.** Anyone who can reach it can use it: an attacker could receive a live copy of every new finding as it is logged, use the service to reach internal systems that should stay private, and collect the key it uses to identify itself. It needs a redesign rather than a quick patch, which did not fit in this review: about 3 to 5 days. Until then it is switched off. It is not part of the deployment, and network rules stop the main application from reaching it. The cost is that users receive no automatic notifications in the meantime.

**2. Published keys still have to be changed.** Several keys and passwords were written into the code and published with it. The main application no longer contains them, but any system that still accepts them stays exposed until they are replaced. This is done by the teams that own those systems rather than in the code, so it could not be completed here. It takes about half a day.

**3. There is no limit on password guessing.** Anyone can keep trying passwords against an account, sign-up accepts very short passwords, and sign-up also reveals whether an account already exists. A proper fix needs decisions on password rules and account lockout, which belong to the product owner. Until then the only protection is that each guess is deliberately slow. A basic limit at the network entry point can be added within hours; the full fix takes 1 to 2 days.

Lower risks, all described in the [remediation plan](remediation-plan.md): operating-system components waiting for fixes from their vendor (the application does not use the affected parts), sessions and share links that cannot be cancelled before they expire, and data held in a single database file on one server.

## Recommended next steps

1. **This week:** change the published keys, and add an automatic check that stops keys being saved in the code again. *Half a day.*
2. **Before go-live:** limit login attempts at the network entry point, then add password rules, account lockout and email confirmation for new accounts. *A few hours, then 1 to 2 days.*
3. **Before notifications are switched on:** rebuild the notification service so that only the main application can use it, it never sends to internal systems, every message it sends is signed and its outdated components are updated. *3 to 5 days.*
4. **Keep it current:** make the automatic checks mandatory before any change is accepted, rebuild and re-check the application every week, and let updates to third-party software arrive automatically. *Half a day to set up.*
5. **Before more customers rely on it:** move to a managed database with backups and a standby copy, and add a way to cancel sessions and share links early. *About 1 to 2 weeks.*
6. **Make it a habit:** review the security of every new feature while it is designed (the first version of the sharing feature had two serious weaknesses that this review caught), send security events such as failed logins and locked links to central monitoring with alerts, and have the application tested by an independent team before go-live.

Details: [findings](findings.md) (all 20 weaknesses and how they were rated), [remediation plan](remediation-plan.md) (each fix, what remains, effort and interim controls), and the raw scan results [before](../reports/) and [after](../reports/final/) the fixes.
