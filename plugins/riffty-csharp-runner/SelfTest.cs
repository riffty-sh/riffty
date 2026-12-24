namespace RifftyCSharpRunner;

public static class SelfTest
{
    public static int Run()
    {
        var passed = 0;

        // Test 1: CS-SEM-001 resolves aliased MD5/SHA1 with Safe autofix
        {
            var src = """
                using LegacyHash = System.Security.Cryptography.MD5;
                class Crypto {
                    void Run() {
                        using var h = LegacyHash.Create();
                    }
                }
                """;
            var diags = RoslynAnalyzer.AnalyzeWorkspace([new InputFile("Crypto.cs", src)]);
            var hit = diags.FirstOrDefault(d => d.RuleId == "CS-SEM-001");
            if (hit is null || hit.Fix is null || hit.Fix.Applicability != "safe")
            {
                Console.Error.WriteLine("FAIL Test 1: CS-SEM-001 did not detect aliased MD5.Create() with safe fix");
                return 1;
            }
            passed++;
        }

        // Test 2: CS-SEM-002 flags Task<string>.Result inside async, ignores non-Task .Result
        {
            var src = """
                using System.Threading.Tasks;
                class Box { public string Result => "ok"; }
                class Svc {
                    public async Task<string> Run(Task<string> t, Box b) {
                        t.Wait();
                        var x = b.Result;
                        return t.Result;
                    }
                }
                """;
            var diags = RoslynAnalyzer.AnalyzeWorkspace([new InputFile("Svc.cs", src)]);
            var hits = diags.Where(d => d.RuleId == "CS-SEM-002").ToList();
            if (hits.Count != 2)
            {
                Console.Error.WriteLine($"FAIL Test 2: expected 2 CS-SEM-002 hits (t.Wait + t.Result, NOT b.Result), got {hits.Count}");
                return 1;
            }
            passed++;
        }

        // Test 3: CS-SEM-003 flags undisposed MemoryStream, ignores `using var` and returned/disposed locals
        {
            var src = """
                using System.IO;
                class Streams {
                    public MemoryStream Make() {
                        var leaked = new MemoryStream();
                        using var managed = new MemoryStream();
                        var explicitDispose = new MemoryStream();
                        explicitDispose.Dispose();
                        var returned = new MemoryStream();
                        return returned;
                    }
                }
                """;
            var diags = RoslynAnalyzer.AnalyzeWorkspace([new InputFile("Streams.cs", src)]);
            var hits = diags.Where(d => d.RuleId == "CS-SEM-003").ToList();
            if (hits.Count != 1 || !hits[0].Message.Contains("leaked"))
            {
                Console.Error.WriteLine($"FAIL Test 3: expected exactly 1 CS-SEM-003 hit on `leaked`, got {hits.Count}");
                return 1;
            }
            passed++;
        }

        // Test 4: UTF-16 -> UTF-8 byte offset conversion with multi-byte emoji
        {
            var src = "// 🚀\nusing Legacy = System.Security.Cryptography.SHA1;\nclass C { void F() { using var h = Legacy.Create(); } }\n";
            var diags = RoslynAnalyzer.AnalyzeWorkspace([new InputFile("Utf8.cs", src)]);
            var hit = diags.FirstOrDefault(d => d.RuleId == "CS-SEM-001");
            if (hit is null)
            {
                Console.Error.WriteLine("FAIL Test 4: missing CS-SEM-001");
                return 1;
            }
            var utf8Bytes = System.Text.Encoding.UTF8.GetBytes(src);
            var slice = System.Text.Encoding.UTF8.GetString(utf8Bytes, hit.Start, hit.End - hit.Start);
            if (slice != "Legacy.Create()")
            {
                Console.Error.WriteLine($"FAIL Test 4: expected UTF-8 slice 'Legacy.Create()', got '{slice}'");
                return 1;
            }
            passed++;
        }

        Console.WriteLine($"riffty-csharp-runner self-test: PASS ({passed}/4 tests)");
        return 0;
    }
}
