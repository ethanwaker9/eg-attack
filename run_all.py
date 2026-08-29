import run_attack1
import run_attack2
import run_attack3
import run_attack4


def main():
    for m in (run_attack1, run_attack2, run_attack3, run_attack4):
        m.main()
        print()


if __name__ == "__main__":
    main()
