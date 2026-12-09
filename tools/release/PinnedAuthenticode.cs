// Cryptographic Authenticode validation against an explicit certificate pin.
// Uses Windows SIP for the subject digest; does not change OS trust stores.
// https://learn.microsoft.com/windows/win32/api/mssip/nf-mssip-cryptsipverifyindirectdata
// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptmsgcontrol
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using System.Security.Principal;
using System.Text;

namespace HeatRelease {
    public static class PinnedAuthenticode {
        [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential)] struct Algorithm { public IntPtr Oid; public Blob Parameters; }
        [StructLayout(LayoutKind.Sequential)] struct Attribute { public IntPtr Oid; public Blob Value; }
        [StructLayout(LayoutKind.Sequential)] struct Indirect { public Attribute Data; public Algorithm Algorithm; public Blob Digest; }
        [StructLayout(LayoutKind.Sequential)] struct VerifySignature {
            public uint Size; public IntPtr Provider; public uint Index; public uint Type; public IntPtr Signer;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct Subject {
            public uint Size; public IntPtr Guid; public IntPtr File;
            [MarshalAs(UnmanagedType.LPWStr)] public string FileName;
            [MarshalAs(UnmanagedType.LPWStr)] public string DisplayName;
            public uint Reserved1, Version; public IntPtr Provider; public Algorithm Algorithm;
            public uint Flags, Encoding, Reserved2, Capi, Security, Index, Choice;
            public IntPtr Additional, Client;
        }
        [DllImport("crypt32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [return:MarshalAs(UnmanagedType.Bool)] static extern bool CryptQueryObject(uint type, string path, uint content, uint format, uint flags,
            out uint encoding, out uint actualContent, out uint actualFormat, out IntPtr store, out IntPtr message, IntPtr context);
        [DllImport("crypt32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptMsgGetParam(IntPtr message, uint parameter, uint index, byte[] data, ref uint size);
        [DllImport("crypt32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptMsgControl(IntPtr message, uint flags, uint operation, ref VerifySignature parameters);
        [DllImport("crypt32.dll", CharSet=CharSet.Ansi, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptDecodeObjectEx(uint encoding, string type, byte[] encoded, uint size, uint flags, IntPtr allocator, out IntPtr decoded, ref uint decodedSize);
        [DllImport("crypt32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool CryptMsgClose(IntPtr message);
        [DllImport("crypt32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll", CharSet=CharSet.Unicode, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptSIPRetrieveSubjectGuid(string file, IntPtr handle, out Guid guid);
        [DllImport("crypt32.dll", SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptSIPVerifyIndirectData(ref Subject subject, IntPtr indirect);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptAcquireContextW(out IntPtr provider,string container,string name,uint type,uint flags);
        [DllImport("advapi32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool CryptReleaseContext(IntPtr provider,uint flags);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr allocation);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path,uint access,uint sharing,IntPtr security,uint disposition,uint attributes,IntPtr template);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint revision,out IntPtr descriptor,out uint size);
        [DllImport("advapi32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)]
        static extern bool SetKernelObjectSecurity(SafeFileHandle handle,uint information,IntPtr descriptor);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder path,uint length,uint flags);

        static string CanonicalDirectory(string path) {
            using (SafeFileHandle handle=CreateFileW(Path.GetFullPath(path),0x80,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)) {
                Require(!handle.IsInvalid,"directory identity");
                StringBuilder name=new StringBuilder(32768);
                uint length=GetFinalPathNameByHandleW(handle,name,(uint)name.Capacity,0);
                Require(length>0 && length<name.Capacity,"canonical directory");
                string value=name.ToString();
                if (value.StartsWith(@"\\?\UNC\",StringComparison.OrdinalIgnoreCase)) return @"\\"+value.Substring(8);
                if (value.StartsWith(@"\\?\",StringComparison.Ordinal)) return value.Substring(4);
                return value;
            }
        }
        public static string OwnedTemporaryDirectory(string path,string prefix) {
            string target=CanonicalDirectory(path);
            string root=CanonicalDirectory(Path.GetTempPath()).TrimEnd('\\')+"\\";
            if (!target.StartsWith(root,StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(target).StartsWith(prefix,StringComparison.Ordinal))
                throw new IOException("Refusing cleanup outside the named temporary directory.");
            return target;
        }

        public static void CreatePrivateFile(string path,byte[] bytes) {
            if (!Path.IsPathRooted(path)) throw new ArgumentException("Private certificate store requires an absolute path.");
            using (SafeFileHandle handle=CreateFileW(path,0x40040000,0,IntPtr.Zero,1,0x80,IntPtr.Zero)) {
                Require(!handle.IsInvalid,"private store creation (existing files are never replaced)");
                IntPtr descriptor=IntPtr.Zero; uint size;
                try {
                    string sid=WindowsIdentity.GetCurrent().User.Value;
                    Require(ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;;FA;;;"+sid+")",1,out descriptor,out size),"private store ACL");
                    Require(SetKernelObjectSecurity(handle,0x80000004,descriptor),"private store permissions");
                    using (FileStream file=new FileStream(handle,FileAccess.Write)) { file.Write(bytes,0,bytes.Length); file.Flush(true); }
                } finally { if (descriptor!=IntPtr.Zero) LocalFree(descriptor); }
            }
        }

        static void Require(bool success, string stage) {
            if (!success) throw new CryptographicException("Pinned Authenticode " + stage + " failed (" + Marshal.GetLastWin32Error() + ").");
        }
        static byte[] Parameter(IntPtr message, uint parameter, uint limit) {
            uint size=0;
            Require(CryptMsgGetParam(message,parameter,0,null,ref size),"parameter size");
            if (size==0 || size>limit) throw new CryptographicException("Bounded Authenticode parameter rejected.");
            byte[] data=new byte[size];
            Require(CryptMsgGetParam(message,parameter,0,data,ref size),"parameter read");
            if (size!=data.Length) throw new CryptographicException("Authenticode parameter size changed.");
            return data;
        }
        public static string Fingerprint(X509Certificate2 certificate) {
            using (SHA256 hash=SHA256.Create()) {
                return BitConverter.ToString(hash.ComputeHash(certificate.RawData)).Replace("-","").ToLowerInvariant();
            }
        }
        public static void Verify(string path, X509Certificate2 certificate, string expectedFingerprints) {
            if (certificate==null || String.IsNullOrEmpty(expectedFingerprints))
                throw new CryptographicException("Authenticode publisher certificate or pin set is missing.");
            string[] pins=expectedFingerprints.Split(new char[]{';'},StringSplitOptions.None);
            if (pins.Length<1 || pins.Length>2) throw new CryptographicException("Authenticode pin set size rejected.");
            for (int i=0;i<pins.Length;i++) {
                if (pins[i].Length!=64) throw new CryptographicException("Authenticode SHA-256 pin format rejected.");
                foreach (char c in pins[i]) if (!((c>='0' && c<='9') || (c>='a' && c<='f')))
                    throw new CryptographicException("Authenticode SHA-256 pin format rejected.");
                for (int j=0;j<i;j++) if (String.Equals(pins[i],pins[j],StringComparison.Ordinal))
                    throw new CryptographicException("Duplicate Authenticode SHA-256 pin rejected.");
            }
            string fingerprint=Fingerprint(certificate);
            bool matched=false;
            foreach (string pin in pins) if (String.Equals(fingerprint,pin,StringComparison.Ordinal)) matched=true;
            if (!matched)
                throw new CryptographicException("Authenticode publisher certificate does not match an independently reviewed SHA-256 pin.");
            DateTime now=DateTime.UtcNow;
            if (now<certificate.NotBefore.ToUniversalTime() || now>certificate.NotAfter.ToUniversalTime())
                throw new CryptographicException("Pinned certificate is outside its validity period.");
            bool codeSigning=false, digitalSignature=false;
            foreach (X509Extension extension in certificate.Extensions) {
                X509EnhancedKeyUsageExtension eku=extension as X509EnhancedKeyUsageExtension;
                if (eku!=null) foreach (Oid oid in eku.EnhancedKeyUsages) if (oid.Value=="1.3.6.1.5.5.7.3.3") codeSigning=true;
                X509KeyUsageExtension usage=extension as X509KeyUsageExtension;
                if (usage!=null && (usage.KeyUsages & X509KeyUsageFlags.DigitalSignature)!=0) digitalSignature=true;
            }
            if (!codeSigning || !digitalSignature) throw new CryptographicException("Pinned certificate must explicitly authorize code signing and digital signatures.");
            IntPtr store=IntPtr.Zero, message=IntPtr.Zero, decoded=IntPtr.Zero, guidPointer=IntPtr.Zero, provider=IntPtr.Zero;
            using (FileStream locked=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if (locked.Length==0 || locked.Length>512L*1024*1024) throw new CryptographicException("Signed artifact size rejected.");
                try {
                    uint encoding, content, format;
                    Require(CryptQueryObject(1,path,0x400,2,0,out encoding,out content,out format,out store,out message,IntPtr.Zero),"embedded signature read");
                    if (BitConverter.ToUInt32(Parameter(message,5,4),0)!=1) throw new CryptographicException("Exactly one primary Authenticode signer is required.");
                    VerifySignature verification=new VerifySignature();
                    verification.Size=(uint)Marshal.SizeOf(typeof(VerifySignature)); verification.Type=2; verification.Signer=certificate.Handle;
                    Require(CryptMsgControl(message,0,19,ref verification),"PKCS7 signature");
                    byte[] encoded=Parameter(message,2,1024*1024);
                    uint decodedSize=0;
                    Require(CryptDecodeObjectEx(encoding,"1.3.6.1.4.1.311.2.1.4",encoded,(uint)encoded.Length,0x8000,IntPtr.Zero,out decoded,ref decodedSize),"indirect digest decode");
                    if (decodedSize<Marshal.SizeOf(typeof(Indirect)) || decodedSize>1024*1024) throw new CryptographicException("Indirect digest size rejected.");
                    Indirect indirect=(Indirect)Marshal.PtrToStructure(decoded,typeof(Indirect));
                    if (Marshal.PtrToStringAnsi(indirect.Algorithm.Oid)!="2.16.840.1.101.3.4.2.1" || indirect.Digest.Size!=32)
                        throw new CryptographicException("Authenticode requires SHA-256.");
                    Guid subjectGuid;
                    Require(CryptSIPRetrieveSubjectGuid(path,IntPtr.Zero,out subjectGuid),"SIP identity");
                    guidPointer=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Guid))); Marshal.StructureToPtr(subjectGuid,guidPointer,false);
                    Subject subject=new Subject(); subject.Size=(uint)Marshal.SizeOf(typeof(Subject)); subject.Guid=guidPointer;
                    subject.File=new IntPtr(-1); subject.FileName=path; subject.Encoding=encoding; subject.Algorithm=indirect.Algorithm;
                    // MSI SIP uses the supplied CryptoAPI provider. RSA_AES
                    // supports SHA-256; a default legacy RSA_FULL provider does not.
                    Require(CryptAcquireContextW(out provider,null,null,24,0xF0000000),"SHA-256 SIP provider");
                    subject.Provider=provider;
                    Require(CryptSIPVerifyIndirectData(ref subject,decoded),"SIP file digest");
                    GC.KeepAlive(certificate);
                } finally {
                    if (provider!=IntPtr.Zero) CryptReleaseContext(provider,0);
                    if (guidPointer!=IntPtr.Zero) Marshal.FreeHGlobal(guidPointer);
                    if (decoded!=IntPtr.Zero) LocalFree(decoded);
                    if (message!=IntPtr.Zero) CryptMsgClose(message);
                    if (store!=IntPtr.Zero) CertCloseStore(store,0);
                }
            }
        }
    }
}
