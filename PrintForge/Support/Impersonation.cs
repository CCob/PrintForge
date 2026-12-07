using NtCoreLib;
using NtCoreLib.Security.Authorization;
using NtCoreLib.Security.Token;
using NtCoreLib.Utilities.Token;
using System;
using System.Linq;
using System.Security.Principal;

namespace PrintForge.Support {

    sealed class NoOpScope : IDisposable {
        public static readonly NoOpScope Instance = new NoOpScope();
        public void Dispose() { }
    }

    //  Reach LocalService (for the NgcIso RPC endpoint) and SYSTEM (for
    //  BioIso + on-disk artefacts under \ServiceProfiles\LocalService).
    //  Cut-down from Shwmae.Utils.Impersonate.
    internal static class Impersonation {

        public static IDisposable As(string account) {

            if (account == null) throw new ArgumentNullException(nameof(account));

            var target = account switch {
                "SYSTEM"         => KnownSids.LocalSystem,
                "LocalService"   => KnownSids.LocalService,
                "NetworkService" => KnownSids.NetworkService,
                _ => throw new ArgumentException($"Only SYSTEM, LocalService, NetworkService supported, got '{account}'")
            };

            //  No-op if we're already impersonating the requested SID —
            //  nested step wrappers must not re-walk winlogon.exe under
            //  LocalService (which can't see it).
            var currentSidStr = WindowsIdentity.GetCurrent().User?.Value;
            if (currentSidStr != null && currentSidStr == target.ToString())
                return NoOpScope.Instance;

            //  Escalate to SYSTEM by dup'ing winlogon.exe's token.  The
            //  walk needs QueryInformation on winlogon, which the caller's
            //  current impersonation may not hold — so briefly revert to
            //  our own (elevated Admin + SeDebug) token for the walk, then
            //  re-enter the target impersonation.
            NtToken systemToken;
            using (ImpersonateProcessToken()) {
                systemToken = DuplicateProcessToken(
                    NtProcess.GetProcesses(ProcessAccessRights.DupHandle | ProcessAccessRights.QueryInformation)
                             .First(p => p.Name.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)));
            }

            if (account == "SYSTEM")
                return systemToken.Impersonate();

            //  LocalService / NetworkService path: enumerate under SYSTEM
            //  (only SYSTEM has MaximumAllowed on other processes' tokens),
            //  grab the service token, release SYSTEM, impersonate.
            NtToken serviceToken;
            using (systemToken.Impersonate()) {
                serviceToken = NtProcess.GetProcesses(ProcessAccessRights.MaximumAllowed)
                    .Where(p => p.OpenToken().User.Sid == target)
                    .Select(DuplicateProcessToken)
                    .First(x => x != null);
            }
            return serviceToken.Impersonate();
        }

        //  Revert the current thread to its own primary token (elevated
        //  Admin + SeDebug).  Used to punch through an existing outer
        //  impersonation for one privileged call.  Disposing the returned
        //  scope restores the previous impersonation.
        //
        //  NtToken.OpenProcessToken can't do this — its access check runs
        //  against the current impersonation.  P/Invoke SetThreadToken
        //  directly; unlike RunImpersonated it persists past return.
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        static extern bool SetThreadToken(IntPtr Thread, IntPtr Token);

        static IDisposable ImpersonateProcessToken() {
            var outer = WindowsIdentity.GetCurrent().AccessToken;
            if (!SetThreadToken(IntPtr.Zero, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception(
                    System.Runtime.InteropServices.Marshal.GetLastWin32Error(),
                    "SetThreadToken(null) failed");
            return new RevertScope(outer);
        }

        sealed class RevertScope : IDisposable {
            readonly Microsoft.Win32.SafeHandles.SafeAccessTokenHandle _outer;
            bool _disposed;
            public RevertScope(Microsoft.Win32.SafeHandles.SafeAccessTokenHandle outer) {
                _outer = outer;
            }
            public void Dispose() {
                if (_disposed) return;
                _disposed = true;
                if (_outer != null && !_outer.IsInvalid && !_outer.IsClosed)
                    SetThreadToken(IntPtr.Zero, _outer.DangerousGetHandle());
            }
        }

        static NtToken DuplicateProcessToken(NtProcess process) {
            var r = process.OpenToken(TokenAccessRights.Duplicate | TokenAccessRights.GenericRead, false);
            return r.IsSuccess ? r.Result.DuplicateToken(SecurityImpersonationLevel.Impersonation) : null;
        }

        public static void EnableDebugAndImpersonate() {
            if (!NtToken.EnableEffectivePrivilege(TokenPrivilegeValue.SeDebugPrivilege) ||
                !NtToken.EnableEffectivePrivilege(TokenPrivilegeValue.SeImpersonatePrivilege))
                throw new UnauthorizedAccessException(
                    "Need SeDebugPrivilege and SeImpersonatePrivilege. Run as elevated Administrator.");
        }
    }
}
