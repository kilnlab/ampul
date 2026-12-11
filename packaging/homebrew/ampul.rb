class Ampul < Formula
  desc "Hardware-isolated MicroVM sandboxes stored in a single portable SQLite file"
  homepage "https://github.com/kilnlab/ampul"
  version "0.3.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-apple-darwin.tar.gz"
      sha256 "d9c294ad920310d41293300ce516294bfabccda4292ac48e200d517c7c47fabc"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "9701530fb9d96007a1f866599217c8be89e7b9e41f50c125e9263aaf2934ae23"
    end
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d793e560b9235ffbd8acdcd0aa777ecbe1599a7170baef51b83b951b8b59e83b"
    end
  end

  depends_on "slp/krun/libkrun" if OS.mac?

  def install
    bin.install "ampul"
    if OS.mac? && File.exist?("entitlements.plist")
      system "/usr/bin/codesign", "--entitlements", "entitlements.plist",
             "--force", "-s", "-", bin/"ampul"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ampul --version")
  end
end
