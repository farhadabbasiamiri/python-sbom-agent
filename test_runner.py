import pytest
import sys

def run_tests():
    print("=" * 50)
    print("Running Python SBOM Agent Unit Tests")
    print("=" * 50)

    result = pytest.main(["-v", "tests"])

    if result == 0:
        print("\nAll tests passed successfully!")
    else:
        print("\nSome tests failed or encountered errors.")

    return result

if __name__ == "__main__":
    sys.exit(run_tests())