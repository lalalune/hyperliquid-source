import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cap
cap.run("v-" + os.environ["STEP"], sys.argv[1:])
