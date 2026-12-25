"""RE-002-node115-data-objects-recipes: the tests of the rerun packet, applied to the objects of the packet recipes."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('data_objects_recipes_checks', HERE / 'test_node115_data_objects_rerun.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / 'research/work-items/RE-002-node115-data-objects-recipes'
checks.TAIL = '-data-objects-recipes.json'


class DataObjectsRecipes(checks.DataObjectsRerun):
    pass
