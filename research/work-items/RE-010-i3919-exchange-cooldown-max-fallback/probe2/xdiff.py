import sys,difflib
sys.argv,args=["x"],sys.argv[1:]
exec(open(""+__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)),"..","probe","compare.py")+"").read().split("so=sys.argv")[0])
so,a,n,t,tn=args[0],int(args[1],16),int(args[2],16),int(args[3],16),int(args[4])
A=norm(rd(so,a,n),a); T=norm(rd(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)),"../../../../artifacts/node/115/hl-node"),t,tn),t)
print(len(A),len(T))
for d in difflib.unified_diff(A,T,lineterm="",n=1): print(d)
