import json
import sys

if __name__ == "__main__":
        
    if len(sys.argv):
        print(sys.argv)
        args = json.loads(sys.argv[1])
        filePath = args.get('mainFilePath')
        functionName = args.get('fnname')
        arguments = args.get('arguments')
        
        if filePath and functionName == "get_settings_data" :
            import importlib.util
            import sys
            spec = importlib.util.spec_from_file_location("module.main", filePath)
            foo  = importlib.util.module_from_spec(spec)
            sys.modules["module.main"] = foo
            spec.loader.exec_module(foo)
            print("___result___",json.dumps(foo.__dict__[functionName]()))
        else:
            import importlib.util
            import sys
            spec = importlib.util.spec_from_file_location("module.main", filePath)
            foo  = importlib.util.module_from_spec(spec)
            sys.modules["module.main"] = foo
            spec.loader.exec_module(foo)
            print("___result___",json.dumps(foo.__dict__[functionName](arguments)))
            
    else:
        pass