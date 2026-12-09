# Homebrew formula for pqswitch.
#
# While the repository is private, install from a local checkout with
#   scripts/brew-install-local.sh
# which builds a versioned copy of this formula in a local tap.
# Once a release tarball is public, add `url` and `sha256` lines for it here.
class Pqswitch < Formula
  desc "One-click switch from RSA keys to post-quantum algorithms on OpenSSL 3.5+"
  homepage "https://prateekkokhshrestha44-ui.github.io/pqswitch/"
  head "https://github.com/prateekkokhshrestha44-ui/pqswitch.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "openssl@3"

  def install
    system "cmake", "-S", ".", "-B", "build",
           "-DBUILD_TESTING=OFF",
           "-DOPENSSL_ROOT_DIR=#{Formula["openssl@3"].opt_prefix}",
           *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "Ready.", shell_output("#{bin}/pqswitch check")

    system bin/"pqswitch", "keygen", "kem", "-o", "kem.key", "--pub", "kem.pub"
    (testpath/"msg.txt").write "hello"
    system bin/"pqswitch", "seal", "-k", "kem.pub", "-i", "msg.txt", "-o", "msg.sealed"
    system bin/"pqswitch", "open", "-k", "kem.key", "-i", "msg.sealed", "-o", "msg.out"
    assert_equal "hello", (testpath/"msg.out").read

    system bin/"pqswitch", "keygen", "ml-dsa", "-o", "sig.key", "--pub", "sig.pub"
    system bin/"pqswitch", "sign", "-k", "sig.key", "-i", "msg.txt", "-o", "msg.sig"
    assert_match "Signature OK", shell_output("#{bin}/pqswitch verify -k sig.pub -i msg.txt -s msg.sig")
  end
end
